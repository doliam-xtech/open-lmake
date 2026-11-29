// This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
// Copyright (c) 2023-2026 Doliam
// This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
// This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

// Job side of the ebpf autodep method.
// The kernel (ebpf.bpf.c) reports, for each syscall of the job accessing files of interest :
// - captures : resolved paths (relative to the repo or to a source dir) together with file info before the syscall modifies anything, and traversed symlinks with their target
// - an End event which closes them and carries the syscall number, its result and its args
// Here, we turn that into the same access reports as the other autodep methods do (cf. record.cc, the semantic of each syscall mirrors what is done there).
// Unlike them, we are not synchronous with the job : we may process an access long after it occurred, when files may have been modified, unlinked or renamed.
// So the rule is that we do not look at the disk : what must be known about files comes from the kernel.
// The exceptions are marked with DISK, they are all corner cases (failed syscalls for which the kernel resolved nothing and the error does not tell whether file exists).

#include <sys/stat.h>
#include <sys/wait.h>

#if HAS_32
	#include "world_32.h"
#endif

#include "app.hh"
#include "disk.hh"
#include "process.hh"
#include "time.hh"
#include "rpc_job_common.hh"

#include "record.hh"
#include "syscall_tab.hh"
#include "gather.hh"

#include "ebpf_client.hh"
#include "ebpf_event.h"
#include "syscall_tab.h"

#include "ebpf.hh"

#ifndef O_TMPFILE
	#define O_TMPFILE 0 // no check for O_TMPFILE if it does not exist
#endif

using namespace Disk       ;
using namespace Time       ;
using namespace EbpfDaemon ;

static constexpr ::array<::array<Comment,SyscallDescr::NSyscalls>,1+HAS_32> CommentTab = []() {
	::array<::array<Comment,SyscallDescr::NSyscalls>,1+HAS_32> tab = {} ;
	#define X(  name,kind,d1,p1,d2,p2,mod,flags,msk,nf) if ( long nr=MACRO_VAL(SYS_##name  ,-1L) ; nr>=0 ) tab[0][nr] = Comment::name ;
	#define X32(name,kind,d1,p1,d2,p2,mod,flags,msk,nf) if ( long nr=MACRO_VAL(SYS32_##name,-1L) ; nr>=0 ) tab[1][nr] = Comment::name ;
	EBPF_TRACKED_SYSCALLS(X)
	#if HAS_32
		EBPF_TRACKED_SYSCALLS(X32)
	#endif
	#undef X
	#undef X32
	return tab ;
}() ;

static Pdate _now(EbpfEventHdr const& hdr) {
	if (hdr.access.stamp_ns) return Pdate( New , hdr.access.stamp_ns ) ;
	else                     return        New                         ;
} ;

void AutodepEbpf::Consumer::init(Gather& g) {
	AutodepEnv const& ade = Record::s_autodep_env() ;
	//
	_gather = &g                                                   ;
	_rp     = RealPath(ade)                                        ;
	_locs   = ::vector( +EBPF_ROOT_ID_SRC_DIR , FileLoc::Unknown ) ;
	//
	_locs[EBPF_ROOT_ID_SUPER ] = FileLoc::Ext     ;
	_locs[EBPF_ROOT_ID_EXTERN] = FileLoc::Ext     ;
	_locs[EBPF_ROOT_ID_ABS   ] = FileLoc::Unknown ;
	_locs[EBPF_ROOT_ID_REPO  ] = FileLoc::Repo    ;
	//
	for( auto const& sd_s         : ade.src_dirs_s ) _locs.push_back(ade.file_loc(sd_s).second) ;
	for( auto const& [v_s,phys_s] : ade.views_s    ) {
		::vector<FileLoc>& phy_locs = _phys_locs.emplace_back() ;
		/**/                                _locs   .push_back(ade.file_loc(v_s).second) ;
		for( ::string const& p_s : phys_s ) phy_locs.push_back(ade.file_loc(p_s).second) ;
	}
}

void AutodepEbpf::Consumer::_handle_hdr( EbpfEventHdr const& hdr , ::string const& path , bool is_dst ) {
	AutodepEnv const& ade       = Record::s_autodep_env()                                  ;
	Comment           c         = CommentTab[bool(hdr.syscall&0x8000)][hdr.syscall&0x7fff] ;
	CommentExts       ces       ;
	bool              is_rename = hdr.kind==EBPF_RENAME || hdr.kind==EBPF_EXCHANGE         ;
	bool              is_canon  = hdr.flags&EBPF_F_CANON                                   ;
	Pdate             now       = _now(hdr)                                                ;
	FileLoc           loc       = _locs[hdr.root_id]                                       ; if (loc==FileLoc::Ext) return ;     // will be needed when dir rename is supported
	//
	// compute accesses
	AccessDigest ad ;
	if (hdr.flags&EBPF_F_OK)
		switch (hdr.kind) {
			case EBPF_LINK     : if (is_dst) ad.write = Yes ; break ;
			case EBPF_RENAME   :
			case EBPF_EXCHANGE :
			case EBPF_WRITE    :
			case EBPF_UNLINK   :             ad.write = Yes ; break ;
		DN}
	switch (hdr.kind) {
		case EBPF_PATH_RES : ces         |= CommentExt::Link ; break ;
		case EBPF_EXEC     :                                   break ;                                                           // XXX : process all open files if !ok as they may not be all reported
		case EBPF_READDIR  : ad.read_dir  = true             ; break ;
	DN}
	if (hdr.flags&EBPF_F_NO_FOLLOW) ces         |= CommentExt::NoFollow ;
	else                            ad.accesses |= Access::Lnk          ;                                                        // we must follow link if it is one
	if (hdr.flags&EBPF_F_DEP_LNK  ) ad.accesses |= Access::Lnk          ;
	if (hdr.flags&EBPF_F_DEP_REG  ) ad.accesses |= Access::Reg          ;
	if (hdr.flags&EBPF_F_DEP_STAT ) ad.accesses |= Access::Stat         ;
	//
	// compute real & loc
	::string real ;
	switch (hdr.root_id) {
		case EBPF_ROOT_ID_ABS  : { if (+path) real = path           ; else return ; } break ;
		case EBPF_ROOT_ID_REPO : { if (+path) real = path.substr(1) ;               } break ;
		default :
			SWEAR( hdr.root_id>=EBPF_ROOT_ID_SRC_DIR , hdr.root_id ) ;
			EbpfRootId      i   = hdr.root_id - EBPF_ROOT_ID_SRC_DIR ;
			::string const* pfx_s ;
			if      (                            i<ade.src_dirs_s.size() ) pfx_s = &ade.src_dirs_s[i]       ;
			else if ( i-=ade.src_dirs_s.size() , i<ade.views_s   .size() ) pfx_s = &ade.views_s   [i].first ;
			else                                                           FAIL(hdr.root_id,ade.src_dirs_s.size(),ade.views_s.size()) ;
			//
			if      (+*pfx_s) { SWEAR( pfx_s->back()=='/' , *pfx_s ) ; real = cat(substr_view(*pfx_s,0,pfx_s->size()-1),path) ; }
			else if (+path  ) { SWEAR( path[0]      =='/' , path   ) ; real = path.substr(1)                                  ; }
	}
	if ( !real                        ) { loc=FileLoc::RepoRoot ; real = "." ; }
	if ( !ad.accesses && ad.write==No ) {                                                                                        // if no access to file, we must ensure its dir is not a link
		if (real=="."){ real = ".."                       ; is_canon = false ; loc = FileLoc::Unknown ; }
		else            real = no_slash(dir_name_s(real)) ;
		ad.accesses |= Access::Lnk ;
	}
	if (hdr.flags&EBPF_F_SEEN_LNK) {
		RealPath::SolveReport sr = _rp.solve( real , hdr.flags&EBPF_F_NO_FOLLOW ) ;
		real = ::move(sr.real    ) ;
		loc  =        sr.file_loc  ;
	} else {
		if (!is_canon            )     real      = mk_canon    (real) ;
		if (loc==FileLoc::Unknown) tie(real,loc) = ade.file_loc(real) ;
	}
	//
	// compute file info
	FileTag  tag ;
	FileInfo fi  ;
	switch (hdr.file_kind) {
		case EBPF_FILE_UNKNOWN : SWEAR( hdr.flags&EBPF_F_STOP , hdr.syscall,hdr.flags,real ) ; fi = {real} ; goto DoneFileInfo ; // job must be stopped or file could change after access
		case EBPF_FILE_EXIST   : tag = FileTag::Reg                                    ;                     break             ; // XXX : find a better way to represent existing files
		case EBPF_FILE_NO_FILE : tag = FileTag::None                                   ;                     break             ;
		case EBPF_FILE_DIR     : tag = FileTag::Dir                                    ;                     break             ;
		case EBPF_FILE_LNK     : tag = FileTag::Lnk                                    ;                     break             ;
		case EBPF_FILE_REG     : tag = hdr.access.size ? FileTag::Reg : FileTag::Empty ;                     break             ;
		case EBPF_FILE_EXE     : tag = FileTag::Exe                                    ;                     break             ;
	DF}
	fi = { hdr.access.size , {New,hdr.access.mtime_ns,tag} } ;
DoneFileInfo :
	//
	if ( is_rename && (hdr.flags&EBPF_F_OK) ) throw_if( fi.tag()==FileTag::Dir , "moving dir ",is_dst?"to ":"",real," not implemented yet" ) ;
	//
	// compute view_idx
	size_t view_idx = Npos ;
	if (hdr.root_id==EBPF_ROOT_ID_ABS) {
		for( size_t i : iota(ade.views_s.size()) )
			if (real.starts_with(ade.views_s[i].first)) { view_idx = i ; break ; }
	} else if (hdr.root_id>=+EBPF_ROOT_ID_SRC_DIR+ade.src_dirs_s.size()) {
		view_idx = hdr.root_id - (+EBPF_ROOT_ID_SRC_DIR+ade.src_dirs_s.size()) ;
	}
	//
	// report accesses
	auto new_access = [&]( FileLoc loc , Pdate pd , ::string&& file , AccessDigest ad , FileInfo fi ) {
		if ( loc>FileLoc::Dep && (loc!=FileLoc::RepoRoot||!ad.read_dir) ) return ;
		if ( loc>FileLoc::Repo                                          ) ad.write = No ;
		//
		_gather->new_access( pd , ::move(file) , ad , fi , Yes/*late*/ , c , ces ) ;
	} ;
	if (view_idx==Npos) {
		new_access( loc , now , ::move(real) , ad , fi ) ;
	} else {
		::string   const& view_s = ade.views_s[view_idx].first  ;
		::vector_s const& phys_s = ade.views_s[view_idx].second ;
		size_t            n      = phys_s.size()                ;
		for( size_t j : iota(n) ) {
			FileLoc      loc2  = _phys_locs[view_idx][j]              ;
			Pdate        now2  { New , now.val()+j }                  ;                                                                                                   // ensure access sequentiality
			::string     file2 = phys_s[j]                            ; if (real.size()>=view_s.size()) file2 << substr_view(real,view_s.size()) ; else rm_slash(file2) ;
			AccessDigest ad2   = ad                                   ;
			FileInfo     fi2   = +fi && j!=n-1 ? FileInfo(file2) : fi ;         // on last lower, {file2} is same as fi and if !fi, file2 exists nowhere
			//
			if (j!=0  ) ad2.write    = No           ;                           // we only write to upper
			if (j!=n-1) ad2.accesses = Access::Stat ;                           // we only read first existing file
			/**/        new_access( loc2 , now2 , ::move(file2) , ad2 , fi2 ) ;
			if ( +fi2 ) break ;                                                 // found file, stop lower processing
		}
	}
}

void AutodepEbpf::Consumer::handle_event( ThreadCtx const& ctx , EbpfEventHdr const& hdr , ::string const& path ) {
	SWEAR( hdr.kind>=EBPF_HAS_DATA , hdr.kind ) ;
	throw_if( hdr.kind==EBPF_PANIC , path ) ;
	_rp.tid = ctx.tid ; //!                                        is_dst
	if (hdr.kind>=EBPF_2) _handle_hdr( ctx.dst_hdr , ctx.dst_path , true  ) ;
	/**/                  _handle_hdr( hdr         , path         , false ) ;
}

// runs in the child, just before execve
// /!\ this function must be malloc free as malloc takes a lock that may be held by another thread at the time process is cloned
int/*rc*/ AutodepEbpf::s_prepare_child(void*) {
	RingBufBase::s_start_job() ;
	return 0 ;
}

void AutodepEbpf::connect() {
	for( [[maybe_unused]] int _ : iota(3) ) {
		if (ring_buf.connect_to_daemon()) return ;
		Child ebpfd {
			.as_session = true
		,	.cmd_line   = { *g_lmake_root_s+"_bin/lmake_ebpfd" , "lmake" }
		,	.stdout     = Child::PipeFd
		} ;
		ebpfd.spawn() ;
		::string reply = ebpfd.stdout.read() ;
		switch (reply[0]) {
			case '0' : ebpfd.wait     () ; break                                             ; // daemon is already running, wait for this new one that will terminate shortly
			case '1' : ebpfd.mk_daemon() ; break                                             ; // daemon has started       , let it live its daemon life
			default  : ebpfd.wait     () ; throw cat("malformed ebpf daemon reply : ",reply) ;
		}
	}
	throw "cannot connect to nor launch daemon"s ;
}

void AutodepEbpf::init(Gather& gather) {
	AutodepEnv const& ade = Record::s_autodep_env() ;
	//
	struct RootInfo {
		RootInfo() = default ;
		RootInfo( NewType , bool hs                            ) : root_info{.root_id=EbpfRootId(+EBPF_ROOT_ID_REPO     ),.is_overlay=false,.has_sub=hs} {}
		RootInfo( NewType , bool hs , size_t i , bool io=false ) : root_info{.root_id=EbpfRootId(+EBPF_ROOT_ID_SRC_DIR+i),.is_overlay=io   ,.has_sub=hs} {}
		EbpfRootInfo root_info  = { .root_id=0 , .is_overlay=false , .has_sub=false } ;
		bool         add_uphill = true                                                ; // if true <=> dir is not a sub-dir of another source and super must be added to its uphill dirs
	} ;
	size_t             n_src_dirs  = ade.src_dirs_s.size() ;
	::vmap_s<RootInfo> abs_roots_s ;                         abs_roots_s.reserve(1/*repo*/+n_src_dirs+ade.views_s.size()) ;
	size_t             i           = 0                     ;
	//                                                                                                                        has_sub
	/**/                                                 abs_roots_s.emplace_back(             ade.repo_root_s  , RootInfo(New,true     ) ) ; // repo has at least admin dir
	for( ::string const& sd_s         : ade.src_dirs_s ) abs_roots_s.emplace_back( mk_glb(sd_s,ade.repo_root_s) , RootInfo(New,false,i++) ) ; // first root_id are for source dirs
	for( auto     const& [v_s,phys_s] : ade.views_s    )
		if ( ::any_of( phys_s , [&](::string const& p_s) { return ade.file_loc(p_s).second<=FileLoc::Dep ; } ) )
			abs_roots_s.emplace_back( mk_glb(v_s ,ade.repo_root_s) , RootInfo(New,false/*has_sub*/,i++,phys_s.size()>1/*is_overlay*/) ) ;
	//
	// sort by size to simplify prefix detection
	::sort( abs_roots_s , [](::pair_s<RootInfo> const& a,::pair_s<RootInfo> const& b) { return a.first.size()<b.first.size() ; } ) ;
	// detect if a source dir lies within another one, in which case we must not add uphill dirs as super-dir, as they lie within englobing source dir
	for( size_t i : iota(abs_roots_s.size()) )
		for( size_t j : iota(i) )
			if (abs_roots_s[i].first.starts_with(abs_roots_s[j].first)) {                                                                     // i lies within j, disable uphill dirs for i
				abs_roots_s[j].second.root_info.has_sub = true  ;
				abs_roots_s[i].second.add_uphill        = false ;
			}
	//
	ring_buf.consumer.init(gather) ;
	//
	ring_buf.readdir_ok = ade.readdir_ok ;
	ring_buf.init() ;
	EbpfRootInfo ext_root_info { .root_id=+EBPF_ROOT_ID_EXTERN , .is_overlay=false , .has_sub=false } ;
	/**/                                       RingBufBase::s_add_root( ext_root_info , ade.repo_root_s+PrivateAdminDirS , false         ) ;
	/**/                                       RingBufBase::s_add_root( ext_root_info , ade.tmp_dir_s                    , false         ) ;  // if within repo
	for( auto const& [sd_s,ri] : abs_roots_s ) RingBufBase::s_add_root( ri.root_info  , sd_s                             , ri.add_uphill ) ;
}
