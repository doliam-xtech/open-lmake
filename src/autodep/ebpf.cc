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
// The exceptions are marked with DISK : for them, the kernel stops the process doing the access (EBPF_F_STOP) until we have processed the event. They are :
// - a symlink was seen while solving the path (EBPF_F_SEEN_LNK)          : path is solved again here, which reads links and /proc/<tid>/cwd or /proc/<tid>/fd/<n>
// - the kernel could not tell the state of the file (EBPF_FILE_UNKNOWN)  : file is lstat'ed
// - the file is accessed through an overlay view                         : all layers but the last one are probed
// - a dir is renamed or exchanged                                        : it is walked and its files are lstat'ed
// - an exec failed                                                       : the interpreter chain is read
// This is not a full guarantee : only the process doing the access is stopped (other processes of the job may go on modifying files) and io_uring workers cannot be stopped at all.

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
	gather = &g            ;
	rp     = RealPath(ade) ;
	//
	for( auto const& [v_s,phys_s] : ade.views_s    ) {
		::vector<FileLoc>& phy_locs = phys_locs.emplace_back() ;
		for( ::string const& p_s : phys_s ) phy_locs.push_back(ade.file_loc(p_s).second) ;
	}
}

struct FileDigest {
	// cxtors & co
	FileDigest( AutodepEbpf::Consumer& consumer , EbpfEventHdr const& hdr , ::string const& path , bool is_dst , bool kernel ) :
		pd      { _now(hdr)                    }
	,	created { bool(hdr.flags&EBPF_F_CREAT) }
	{	//
		bool is_32 = hdr.syscall&0x8000 ;
		#if !HAS_32
			SWEAR(!is_32) ;
		#endif
		SWEAR( (hdr.syscall&0x7fff)<SyscallDescr::NSyscalls , hdr.syscall ) ;
		c = CommentTab[is_32][hdr.syscall&0x7fff] ;
		//
		/**/           _set_accesses (            hdr , is_dst  ) ;
		bool escaped = _set_file     ( consumer , hdr , path    ) ;
		/**/           _set_file_info(            hdr , kernel  ) ;
		/**/           _set_view_idx ( consumer , hdr , escaped ) ;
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
		else                            ad.accesses |= Access::Lnk          ;                   // we must follow link if it is one
		if (hdr.flags&EBPF_F_DEP_LNK  ) ad.accesses |= Access::Lnk          ;
		if (hdr.flags&EBPF_F_DEP_REG  ) ad.accesses |= Access::Reg          ;
		if (hdr.flags&EBPF_F_DEP_STAT ) ad.accesses |= Access::Stat         ;
	}
	bool/*escaped*/ _set_file( AutodepEbpf::Consumer& consumer , EbpfEventHdr const& hdr , ::string const& path ) {
		AutodepEnv const& ade      = Record::s_autodep_env()     ;
		bool              is_canon = hdr.flags & EBPF_F_CANON    ;
		bool              seen_lnk = hdr.flags & EBPF_F_SEEN_LNK ;
		switch (hdr.root_id) {
			case EBPF_ROOT_ID_ABS :
				if (!path) return false/*escaped*/ ;
				real = path ;                                                                   // if path is relative, it relates to repo
			break ;
			default :
				/**/                                                                                            SWEAR( hdr.root_id>=EBPF_ROOT_ID_TRACKED , hdr.kind,hdr.syscall,hdr.root_id,path ) ;
				bool       is_tracked = hdr.root_id<EBPF_ROOT_ID_EXT                                          ;
				EbpfRootId base_rid   = is_tracked ? EBPF_ROOT_ID_TRACKED          : EBPF_ROOT_ID_EXT         ;
				EbpfRootId sz         = is_tracked ? consumer.tracked_infos.size() : consumer.ext_pfxs.size() ;
				EbpfRootId i          = hdr.root_id - base_rid                                                ; SWEAR( i<sz                              , hdr.kind,hdr.syscall,hdr.root_id,path ) ;
				/**/       loc        = is_tracked ? consumer.tracked_infos[i].loc : FileLoc::Ext             ;
				/**/       real       = is_tracked ? consumer.tracked_infos[i].pfx : consumer.ext_pfxs[i]     ;
				//
				if      (+path) { SWEAR( path[0]    =='/' , hdr.kind,hdr.syscall,hdr.root_id,path ) ; real += substr_view( path , 1/*start*/ , path.size()-1 ) ; }
				else if (+real) { SWEAR( real.back()=='/' , hdr.kind,hdr.syscall,hdr.root_id,real ) ; real.pop_back()                                          ; }
		}
		if ( !seen_lnk && loc==FileLoc::Ext )   return false/*escaped*/ ;                       // no need to canonify external files, just need to walk in case it is a dir move
		if ( !real                          ) { loc=FileLoc::RepoRoot ; real = "." ; }
		//
		bool escaped = false ;
		//
		if ( !ad.accesses && ad.write==No ) {
			// if no access to file, we must ensure its dir is not a link, so depend on it
			if (real==".") {
				real     = ".."  ;
				is_canon = false ;
			} else {
				size_t slash ; while ((slash=real.rfind('/'))==real.size()-1) real.pop_back() ; // suppress trailing /'s
				if (slash==Npos) real = "."         ;
				else             real.resize(slash) ;
			}
			if (!path) { loc          = FileLoc::Unknown ; escaped = true ; }                   // we escaped from known root_id
			/**/         ad.accesses |= Access::Lnk      ;
		}
		if (seen_lnk) {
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
			case EBPF_FILE_EXIST   :
				if (!kernel)                                                                    // best effort for kernel threads that cannot be stopped
					SWEAR( hdr.flags&EBPF_F_STOP , hdr.syscall,hdr.flags,hdr.file_kind,real ) ; // job must be stopped or file could change after access
				fi = {real} ;                                                                   // DISK
				return ;
			case EBPF_FILE_NO_FILE : tag = FileTag::None                                   ; break ;
			case EBPF_FILE_DIR     : tag = FileTag::Dir                                    ; break ;
			case EBPF_FILE_LNK     : tag = FileTag::Lnk                                    ; break ;
			case EBPF_FILE_REG     : tag = hdr.access.size ? FileTag::Reg : FileTag::Empty ; break ;
			case EBPF_FILE_EXE     : tag = FileTag::Exe                                    ; break ;
		DF}
		fi = { hdr.access.size , {New,hdr.access.mtime_ns,tag} } ;
	}
	void _set_view_idx( AutodepEbpf::Consumer& consumer , EbpfEventHdr const& hdr , bool escaped ) {
		if ( hdr.root_id==EBPF_ROOT_ID_ABS || escaped ) {
			AutodepEnv const& ade = Record::s_autodep_env() ;
			for( size_t i : iota(ade.views_s.size()) )
				if ( +ade.views_s[i].second && real.starts_with(ade.views_s[i].first) ) {
					view_idx = i ;
					break ;
				}
		} else if ( within1( hdr.root_id , EBPF_ROOT_ID_TRACKED , EBPF_ROOT_ID_EXT ) ) {
			view_idx = consumer.tracked_infos[hdr.root_id-EBPF_ROOT_ID_TRACKED].view_idx ;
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
		if (view_idx==EbpfRootId(-1)) {
			::move(self).new_access(consumer) ;
			return 1/*n_reports*/ ;
		} else {
			AutodepEnv const& ade    = Record::s_autodep_env()      ; SWEAR( view_idx<ade.views_s.size() , view_idx ) ;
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
				if      ( j!=0            ) fd.ad.write = No                              ;     // we only write to upper
				if      ( !fd.ad.accesses ) fd.fi       = {}                              ;     // no need for info if file was not accessed as a dep
				else if ( j==0 && created ) fd.fi       = {}                              ;     // if created, file did not exist in upper
				else if ( j!=n-1          ) fd.fi       = {fd.real}                       ;     // DISK, else in last lower, offical fi is reliable
				//
				bool done = +fd.fi || j==n-1 ;                                                  // in all case, last one is the one
				if ( !done && +fd.ad.accesses ) fd.ad.accesses = Access::Stat ;                 // we only read first existing file (or last one)
				/**/                            ::move(fd).new_access(consumer) ;
				if ( done                     ) return j+1 ;                                    // found file, stop lower processing
			}
			FAIL() ;
		}
	}
	// data
	Pdate        pd       = {}               ;
	FileLoc      loc      = FileLoc::Unknown ;
	::string     real     = {}               ;
	EbpfRootId   view_idx = -1               ;
	FileInfo     fi       = {}               ;
	bool         created  = false            ;
	AccessDigest ad       = {}               ;
	Comment      c        = {}               ;
	CommentExts  ces      = {}               ;
} ;

void AutodepEbpf::Consumer::handle_event( ThreadCtx const& ctx , EbpfEventHdr const& hdr , ::string const& path ) {
	SWEAR( hdr.kind>=EBPF_HAS_DATA , hdr.kind ) ;
	SWEAR( hdr.kind!=EBPF_PANIC               ) ;
	rp.pid = ctx.start.pid ;
	if (hdr.kind>=EBPF_2) { //!                                is_dst
		FileDigest fd_src { self , hdr         , path         , false , ctx.start.kernel } ;
		FileDigest fd_dst { self , ctx.dst_hdr , ctx.dst_path , true  , ctx.start.kernel } ;
		auto do1 = [&]( FileDigest&& fd_src , FileDigest&& fd_dst ) {
			if (hdr.kind==EBPF_EXCHANGE) {
				fd_src.ad.accesses = ~Accesses() ;                                                            // process one-way rename
				fd_dst.ad.accesses = {}          ;                                                            // .
			}
			bool is_dir = fd_src.fi.tag()==FileTag::Dir || fd_dst.fi.tag()==FileTag::Dir ;                    // capture may occur before or after syscall
			if ( (hdr.flags&EBPF_F_OK) && is_dir ) {                                                          // if not ok, we did not actually read nor wrote any sub-file
				if (!ctx.start.kernel) SWEAR( hdr.flags&EBPF_F_STOP , hdr.kind,fd_src.real,fd_dst.real ) ;    // ensure dst is not modified until we have walked it (best effort)
				FileDigest fd_src2 = fd_src ;
				FileDigest fd_dst2 = fd_dst ; if (hdr.kind==EBPF_RENAME) fd_dst2.ad.accesses = Access::Stat ; // only an empty dir can be replaced with !RENAME_NO_REPLACE, so no sub-file
				for( auto const& [f,_] : walk(fd_dst.real,TargetTags) ) {                                     // DISK : in all cases, we now walk after the syscall, so walks destination
					/**/                         fd_src2.real = fd_src.real+f  ;
					/**/                         fd_dst2.real = fd_dst.real+f  ;
					/**/                         fd_src2.fi   = {fd_dst2.real} ;                              // DISK, rename has already occurred
					if (hdr.kind==EBPF_EXCHANGE) fd_dst2.fi   = {fd_src2.real} ;                              // .
					else                         fd_dst2.fi   = {}             ;                              // cannot exist unless echange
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
		vmap_s<Accesses>    files = rp.exec(::move(sr))                                      ;                                            // DISK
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
	AutodepEnv                          const& ade           = Record::s_autodep_env() ;
	::string                            const& rr_s          = ade.repo_root_s         ;
	::vmap_s<::pair_s<bool/*tracked*/>>        roots         ;
	::uset_s                                   abs_dirs_s    ;
	Consumer&                                  consumer      = ring_buf.consumer       ;
	::vector<Consumer::RootInfo>             & tracked_infos = consumer.tracked_infos  ;
	::vector_s                               & ext_pfxs      = consumer.ext_pfxs       ;
	//
	auto add = /*done*/ [&]( ::string const& r_s , bool tracked , bool intermediate=false , bool overlay=false , EbpfRootId view_idx=-1 ) {
		::string abs_r_s  = mk_glb(r_s,rr_s)                  ;
		bool     inserted = abs_dirs_s.insert(abs_r_s).second ;
		//
		if (!inserted) {
			if (intermediate) return true/*done*/                ;
			else              throw cat("duplicate root : ",r_s) ;
		}
		//
		switch (tracked) {
			case true  : ring_buf.add_root( abs_r_s , +EBPF_ROOT_ID_TRACKED+tracked_infos.size() , overlay ) ; tracked_infos.push_back({ r_s , view_idx , ade.file_loc(r_s).second }) ; break ;
			case false : ring_buf.add_root( abs_r_s , +EBPF_ROOT_ID_EXT    +ext_pfxs     .size() , overlay ) ; ext_pfxs     .push_back(  r_s                                        ) ; break ;
		}
		if (!intermediate) roots.emplace_back( r_s , ::pair(::move(abs_r_s),tracked) ) ;
		return false/*done*/ ;
	} ;
	//
	consumer.init(gather) ;
	//
	if (ade.readdir_ok     ) ring_buf.magic_flags |= EBPF_MAGIC_F_READDIR_OK   ;
	if (ade.mount_chroot_ok) ring_buf.magic_flags |= EBPF_MAGIC_F_FORBIDDEN_OK ;
	ring_buf.init() ;
	//
	auto report_view = [&](::vector_s const& phys_s) {
		for( ::string const& p_s : phys_s ) if (ade.file_loc(p_s).second<=FileLoc::Dep) return true  ;
		/**/                                                                            return false ;
	} ;
	//                                                                                                              tracked               intermediate overlay
	/**/                                                                                    add( PrivateAdminDirS , false                                                    ) ;
	/**/                                                                                    add( ade.tmp_dir_s    , false                                                    ) ;
	/**/                                                                                    add( {}               , true                                                     ) ; // repo
	for( ::string const& sd_s : ade.src_dirs_s           )                                  add( sd_s             , true                                                     ) ;
	for( EbpfRootId      i    : iota(ade.views_s.size()) ) { auto const& v=ade.views_s[i] ; add( v.first          , report_view(v.second) , false    , v.second.size()>1 , i ) ; }
	//
	// complete so that all intermediate dirs exist
	for ( auto const& [r_s,abs_r_s_tracked] : roots ) {
		::string const& abs_r_s   = abs_r_s_tracked.first ;
		size_t          e_sz      = 0                     ; // by default, go all the way, including </>
		bool            e_abs     = true                  ;
		bool            e_tracked = false                 ;
		for( auto const& [e_s,abs_tracked] : roots ) {
			::string const& abs_e_s = abs_tracked.first ;
			if (abs_e_s.size()>=abs_r_s.size()) continue ;  // search englobing, excluding self
			if (!abs_r_s.starts_with(abs_e_s) ) continue ;  // .
			e_tracked = abs_tracked.second ;
			e_sz      = e_s.size()         ;
			e_abs     = is_abs(e_s)        ;
			break ;                                         // found englobing
		}
		::string d_s =
			is_abs(r_s) ? ( e_abs ? r_s              : mk_lcl(r_s,rr_s) )
			:             ( e_abs ? mk_glb(r_s,rr_s) : r_s              )
		;
		if (d_s.size()>e_sz)
			for(;;) {
				d_s = dir_name_s(d_s) ;
				if (d_s.size()<=e_sz                             ) break ;
				if (add( d_s , e_tracked , true/*intermediate*/ )) break ;
			}
	}
}
