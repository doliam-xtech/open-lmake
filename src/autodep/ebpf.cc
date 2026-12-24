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
	gather = &g                                                   ;
	rp     = RealPath(ade)                                        ;
	locs   = ::vector( +EBPF_ROOT_ID_SRC_DIR , FileLoc::Unknown ) ;
	//
	locs[EBPF_ROOT_ID_SUPER ] = FileLoc::Ext     ;
	locs[EBPF_ROOT_ID_EXTERN] = FileLoc::Ext     ;
	locs[EBPF_ROOT_ID_ABS   ] = FileLoc::Unknown ;
	locs[EBPF_ROOT_ID_REPO  ] = FileLoc::Repo    ;
	//
	for( auto const& sd_s         : ade.src_dirs_s ) locs.push_back(ade.file_loc(sd_s).second) ;
	for( auto const& [v_s,phys_s] : ade.views_s    ) {
		::vector<FileLoc>& phy_locs = phys_locs.emplace_back() ;
		/**/                                locs    .push_back(ade.file_loc(v_s).second) ;
		for( ::string const& p_s : phys_s ) phy_locs.push_back(ade.file_loc(p_s).second) ;
	}
}

struct FileDigest {
	// cxtors & co
	FileDigest( AutodepEbpf::Consumer& consumer , EbpfEventHdr const& hdr , ::string const& path , bool is_dst , bool kernel ) :
		pd      { _now(hdr)                                                }
	,	loc     { consumer.locs[hdr.root_id]                               }
	,	created { bool(hdr.flags&EBPF_F_CREAT)                             }
	,	c       { CommentTab[bool(hdr.syscall&0x8000)][hdr.syscall&0x7fff] }
	{
		/**/           _set_accesses (            hdr , is_dst  ) ;
		bool escaped = _set_file     ( consumer , hdr , path    ) ;
		/**/           _set_file_info(            hdr , kernel  ) ;
		/**/           _set_view_idx (            hdr , escaped ) ;
	}
private :
	void _set_accesses( EbpfEventHdr const& hdr , bool is_dst ) {
		if (hdr.flags&EBPF_F_OK)
			switch (hdr.kind) {
				case EBPF_LINK     : if (is_dst) ad.write = Yes ; break ;
				case EBPF_RENAME   :
				case EBPF_EXCHANGE :
				case EBPF_WRITE    :
				case EBPF_UNLINK   :             ad.write = Yes ; break ;
			DN}
		switch (hdr.kind) {
			case EBPF_PATH_RES : ces |= CommentExt::Link ; break ;
			case EBPF_READDIR  : ad.read_dir = true      ; break ;
		DN}
		if (hdr.flags&EBPF_F_NO_FOLLOW) ces         |= CommentExt::NoFollow ;
		else                            ad.accesses |= Access::Lnk          ;                                             // we must follow link if it is one
		if (hdr.flags&EBPF_F_DEP_LNK  ) ad.accesses |= Access::Lnk          ;
		if (hdr.flags&EBPF_F_DEP_REG  ) ad.accesses |= Access::Reg          ;
		if (hdr.flags&EBPF_F_DEP_STAT ) ad.accesses |= Access::Stat         ;
	}
	bool/*escaped*/ _set_file( AutodepEbpf::Consumer& consumer , EbpfEventHdr const& hdr , ::string const& path ) {
		AutodepEnv const& ade      = Record::s_autodep_env() ;
		bool              is_canon = hdr.flags&EBPF_F_CANON  ;
		bool              escaped  = false                   ;
		switch (hdr.root_id) {
			case EBPF_ROOT_ID_ABS  : { if (+path) real = path           ; else return escaped ; } break ;
			case EBPF_ROOT_ID_REPO : { if (+path) real = path.substr(1) ;                       } break ;
			default :
				SWEAR( hdr.root_id>=EBPF_ROOT_ID_SRC_DIR , hdr.kind,hdr.syscall,hdr.root_id,path ) ;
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
		if ( !ad.accesses && ad.write==No ) {                                                                             // if no access to file, we must ensure its dir is not a link
			if (real==".") { real         = ".."                       ; is_canon = false ; }
			else             real         = no_slash(dir_name_s(real)) ;
			if (!path    ) { loc          = FileLoc::Unknown           ; escaped  = true  ; }                             // we escaped from known root_id
			/**/             ad.accesses |= Access::Lnk                ;
		}
		if (hdr.flags&EBPF_F_SEEN_LNK) {
			RealPath::SolveReport sr = consumer.rp.solve( mk_glb(real,ade.repo_root_s) , hdr.flags&EBPF_F_NO_FOLLOW ) ;
			real = ::move(sr.real    ) ;
			loc  =        sr.file_loc  ;
		} else {
			if (!is_canon            )     real      = mk_canon    (real) ;
			if (loc==FileLoc::Unknown) tie(real,loc) = ade.file_loc(real) ;
		}
		return escaped ;
	}
	void _set_file_info( EbpfEventHdr const& hdr , bool kernel ) {
		FileTag  tag ;
		switch (hdr.file_kind) {
			case EBPF_FILE_UNKNOWN :
				if (!kernel)                                                                                              // best effort for kernel threads that cannot be stopped
					SWEAR( hdr.flags&EBPF_F_STOP , hdr.syscall,hdr.flags,real ) ;                                         // job must be stopped or file could change after access
				fi = {real} ;
				return ;
			case EBPF_FILE_EXIST   : tag = FileTag::Reg                                    ;                     break  ; // XXX : find a better way to represent existing files
			case EBPF_FILE_NO_FILE : tag = FileTag::None                                   ;                     break  ;
			case EBPF_FILE_DIR     : tag = FileTag::Dir                                    ;                     break  ;
			case EBPF_FILE_LNK     : tag = FileTag::Lnk                                    ;                     break  ;
			case EBPF_FILE_REG     : tag = hdr.access.size ? FileTag::Reg : FileTag::Empty ;                     break  ;
			case EBPF_FILE_EXE     : tag = FileTag::Exe                                    ;                     break  ;
		DF}
		fi = { hdr.access.size , {New,hdr.access.mtime_ns,tag} } ;
	}
	void _set_view_idx( EbpfEventHdr const& hdr , bool escaped ) {
		AutodepEnv const& ade = Record::s_autodep_env() ;
		if ( hdr.root_id==EBPF_ROOT_ID_ABS || escaped || !(hdr.flags&EBPF_F_CANON) ) {
			for( size_t i : iota(ade.views_s.size()) )
				if ( +ade.views_s[i].second && real.starts_with(ade.views_s[i].first) ) {
					view_idx = i ;
					break ;
				}
		} else if (hdr.root_id>=+EBPF_ROOT_ID_SRC_DIR+ade.src_dirs_s.size()) {
			view_idx = hdr.root_id - (+EBPF_ROOT_ID_SRC_DIR+ade.src_dirs_s.size()) ;
		}
	}
	// services
public :
	void new_access(AutodepEbpf::Consumer const& consumer) && {
		if ( loc>FileLoc::Dep && (loc!=FileLoc::RepoRoot||!ad.read_dir) ) return ;
		//
		AccessDigest ad2 = ad ; if (loc>FileLoc::Repo) ad2.write = No ;
		consumer.gather->new_access( pd , ::move(real) , ad2 , fi , Yes/*late*/ , c , ces ) ;
	} ;
	size_t/*n_reports*/ report(AutodepEbpf::Consumer const& consumer) && {
		if (view_idx==Npos) {
			::move(self).new_access(consumer) ;
			return 1/*n_reports*/ ;
		} else {
			AutodepEnv const& ade    = Record::s_autodep_env()      ;
			::string   const& view_s = ade.views_s[view_idx].first  ;
			::vector_s const& phys_s = ade.views_s[view_idx].second ;
			size_t            n      = phys_s.size()                ;
			::string_view     sfx    ;                                if (real.size()>=view_s.size()) sfx = substr_view(real,view_s.size()) ;
			for( size_t j : iota(n) ) {
				FileDigest fd = self ;
				/**/                        fd.loc      = consumer.phys_locs[view_idx][j] ;
				/**/                        fd.pd       = Pdate( New , pd.val()+j )       ;
				if      ( +sfx            ) fd.real     = phys_s[j] + sfx                 ;
				else                        fd.real     = no_slash(phys_s[j])             ;
				if      ( j!=0            ) fd.ad.write = No                              ;                               // we only write to upper
				if      ( !fd.ad.accesses ) fd.fi       = {}                              ;                               // no need for info if file was not accessed as a dep
				else if ( j==0 && created ) fd.fi       = {}                              ;                               // if created, file did not exist in upper
				else if ( j!=n-1          ) fd.fi       = {fd.real}                       ;                               // in last lower, offical fi is reliable
				//
				bool done = +fd.fi || j==n-1 ;                                                                            // in all case, last one is the one
				if ( !done && +fd.ad.accesses ) fd.ad.accesses = Access::Stat ;                                           // we only read first existing file (or last one)
				/**/                            ::move(fd).new_access(consumer) ;
				if ( done                     ) return j+1 ;                                                              // found file, stop lower processing
			}
			FAIL() ;
		}
	}
	// data
	Pdate        pd       = {}    ;
	FileLoc      loc      = {}    ;
	::string     real     = {}    ;
	size_t       view_idx = Npos  ;
	FileInfo     fi       = {}    ;
	bool         created  = false ;
	AccessDigest ad       = {}    ;
	Comment      c        = {}    ;
	CommentExts  ces      = {}    ;
} ;

void AutodepEbpf::Consumer::handle_event( ThreadCtx const& ctx , EbpfEventHdr const& hdr , ::string const& path ) {
	SWEAR( hdr.kind>=EBPF_HAS_DATA , hdr.kind ) ;
	SWEAR( hdr.kind!=EBPF_PANIC               ) ;
	rp.tid = ctx.start.tid ;
	if (hdr.kind>=EBPF_2) { //!                                is_dst
		FileDigest fd_src { self , hdr         , path         , false , ctx.start.kernel } ;
		FileDigest fd_dst { self , ctx.dst_hdr , ctx.dst_path , true  , ctx.start.kernel } ;
		auto do1 = [&]( FileDigest&& fd_src , FileDigest&& fd_dst ) {
			if (hdr.kind==EBPF_EXCHANGE) {
				fd_src.ad.accesses = ~Accesses() ;                                                                     // process one-way rename
				fd_dst.ad.accesses = {}          ;                                                                     // .
			}
			bool is_dir = fd_src.fi.tag()==FileTag::Dir || fd_dst.fi.tag()==FileTag::Dir ;                             // capture may occur before or after syscall
			if ( (hdr.flags&EBPF_F_OK) && is_dir ) {                                                                   // if not ok, we did not actually read nor wrote any sub-file
				SWEAR( hdr.flags&EBPF_F_STOP , hdr.kind,fd_src.real,fd_dst.real ) ;                                    // ensure dst is not modified until we have walked it
				FileDigest fd_src2 = fd_src ;
				FileDigest fd_dst2 = fd_dst ; if (hdr.kind==EBPF_RENAME) fd_dst2.ad.accesses = Access::Stat ;          // only an empty dir can be replaced with !RENAME_NO_REPLACE, so no sub-file
				for( auto const& [f,_] : walk(fd_dst.real,TargetTags) ) {                                              // in all cases, we now walk after the syscall, so walks destination
					/**/                         fd_src2.real = fd_src.real+f  ;
					/**/                         fd_dst2.real = fd_dst.real+f  ;
					/**/                         fd_src2.fi   = {fd_dst2.real} ;                                       // rename has already occurred
					if (hdr.kind==EBPF_EXCHANGE) fd_dst2.fi   = {fd_src2.real} ;                                       // .
					else                         fd_dst2.fi   = {}             ;                                       // cannot exist unless echange
					::move(fd_src2).report(self) ;
					::move(fd_dst2).report(self) ;
				}
			} else {
				::move(fd_src).report(self) ;
				::move(fd_dst).report(self) ;
			}
		} ;
		if (hdr.kind==EBPF_EXCHANGE) do1( ::copy(fd_dst) , ::copy(fd_src) ) ;
		/**/                         do1( ::move(fd_src) , ::move(fd_dst) ) ;
	} else if ( hdr.kind==EBPF_EXEC && !(hdr.flags&EBPF_F_OK) ) {
		SWEAR( hdr.flags&EBPF_F_STOP , hdr.flags,path ) ;
		FileDigest          fd    { self , hdr , path , false/*is_dst*/ , ctx.start.kernel } ;
		Record::SolveReport sr    ;                                                            sr.real = fd.real ; sr.file_loc = fd.loc ; // links are already reported
		vmap_s<Accesses>    files = rp.exec(::move(sr))                                      ;
		for( auto const& [f,as] : files ) {
			EbpfEventHdr hdr2 = hdr ;
			/**/                           hdr2.root_id    = EBPF_ROOT_ID_ABS           ;
			/**/                           hdr2.flags      = EBPF_F_CANON | EBPF_F_STOP ;
			if (as[Access::Lnk]          ) hdr2.flags     |= EBPF_F_DEP_LNK             ;
			if (as[Access::Reg]          ) hdr2.flags     |= EBPF_F_DEP_REG             ;
			if (as==Accesses(Access::Lnk)) hdr2.kind       = EBPF_PATH_RES              ;
			else                           hdr2.kind       = EBPF_READ                  ;
			/**/                           hdr2.file_kind  = EBPF_FILE_UNKNOWN          ;
			FileDigest( self , hdr2 , f , false/*is_dst*/ , ctx.start.kernel ).report(self) ;
		}
	} else {
		FileDigest( self , hdr , path , false/*is_dst*/ , ctx.start.kernel ).report(self) ;
	}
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
		::string reply = ebpfd.stdout.read() ;                // if spanwed, daemon will be ready when stdout is closed
		ebpfd.wait() ;                                        // daemon may be already running, but in all cases, child exists and a grand-child is spawned if necessary
		if (+reply) throw cat("ebpf daemon error : ",reply) ;
	}
	throw "cannot connect to nor launch ebpf daemon"s ;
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
	for( auto     const& [v_s,phys_s] : ade.views_s    ) {
		if ( ::any_of( phys_s , [&](::string const& p_s) { return ade.file_loc(p_s).second<=FileLoc::Dep ; } ) )
			abs_roots_s.emplace_back( mk_glb(v_s ,ade.repo_root_s) , RootInfo(New,false/*has_sub*/,i,phys_s.size()>1/*is_overlay*/) ) ;
		i++ ;
	}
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
	if (ade.readdir_ok     ) ring_buf.magic_flags |= EBPF_MAGIC_F_READDIR_OK   ;
	if (ade.mount_chroot_ok) ring_buf.magic_flags |= EBPF_MAGIC_F_FORBIDDEN_OK ;
	ring_buf.init() ;
	EbpfRootInfo ext_root_info { .root_id=+EBPF_ROOT_ID_EXTERN , .is_overlay=false , .has_sub=false } ;
	/**/                                       ring_buf.add_root( ext_root_info , ade.repo_root_s+PrivateAdminDirS , false         ) ;
	/**/                                       ring_buf.add_root( ext_root_info , ade.tmp_dir_s                    , false         ) ;        // if within repo
	for( auto const& [sd_s,ri] : abs_roots_s ) ring_buf.add_root( ri.root_info  , sd_s                             , ri.add_uphill ) ;
}
