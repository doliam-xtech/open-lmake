// This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
// Copyright (c) 2023-2026 Doliam
// This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
// This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

// Root daemon for the ebpf autodep method.
// It loads and attaches the BPF programs ONCE (so every syscall on the machine traverses a single program set), then serves unprivileged job clients
// (job_exec/lautodep) over a unix socket : each client gets a private per-job ring buffer (fd passed via SCM_RIGHTS) into which the kernel routes that
// job's file-access events. The clients themselves never touch bpf() and need no privileges.
//
// The hooks used by the BPF programs are not all guaranteed interfaces (some may be inlined, renamed or have their signature changed from kernel to kernel).
// So, at start-up, the daemon runs a self-test : it traces a child that performs each kind of access and checks that the expected events are received.
// If not, it refuses to start (missing an access would silently lead to wrong builds).
//
// Each client is served by its own thread : registering and releasing a ring buffer in the kernel implies waiting for a rcu grace period (tens of ms),
// which must not be serialized among jobs.
//
// This is a standalone program (it deliberately avoids the lmake app framework) so as to be easily audited as it runs suid root.

#include <sys/syscall.h>

#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/io_uring.h>
#include <linux/openat2.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>
#include <utime.h>

#include <cerrno>
#include <cstdarg>
#include <cstdint>
#include <cstdlib>
#include <cstring>

#include <array>
#include <atomic>
#include <charconv>
#include <concepts>
#include <exception>
#include <filesystem>
#include <future>
#include <iterator>
#include <limits>
#include <map>
#include <set>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "src/version.hh"
#include "sys_config.h"

#if HAS_CLOSE_RANGE                // should be ok as close_range starts at 5.11 and ebpf at 5.13
	#include <linux/close_range.h>
#endif


#include "syscall_tab.h"

#include "ebpf_client.hh"

#include "ebpf_event.h"
#include "src/autodep/ebpf.skel.h" // must follow ebpf_event.h, auto-generated, so must be located explicitly

#define EBPF_DBG 0

static constexpr uint64_t LmakeTimeoutMs = 300'000          ;    // if auto-launched by open-lmake, exit after timeout idle time (launch time is 1-3s, make it marginal)
static constexpr uint32_t RingBufSz      = EBPF_RING_BUF_SZ ;
static_assert( !(RingBufSz&(RingBufSz-1)) && RingBufSz>=4096 ) ; // required by kernel (power of 2 larger than 4096)

using namespace std                  ;
using namespace std::string_literals ;
using namespace EbpfDaemon           ;

static constexpr uint32_t MaxExcludes  = 16 ; // max number of dirs a job can exclude, so a client cannot make the daemon hold an unbounded number of fds
static constexpr time_t   HelloTimeout = 10 ; // in seconds, a client must not be able to hold a thread without registering a job this memory is allocated in the kernel for each running job

static struct ebpf* _g_skel         = nullptr ;
static int          _g_ring_bufs_fd = -1      ;
static int          _g_root_tabs_fd = -1      ;
static bool         _g_for_test     = false   ;
static bool         _g_for_lmake    = false   ;
static int          _g_random_fd    = -1      ;
static uid_t        _g_nobody       = 65534   ; // while /proc/sys/kernel/overflowuid has not been read

//
// basic utils (no logging)
//

// use constexpr processing rather than                                          #ifdef/#endif so as to discriminate between defined/undefined macros on a single line
template<::integral I,I DfltVal> consteval I _macro_val_str(const char* n_str) {
	I    n      = 0     ;
	bool is_neg = false ;
	int  base   = 10    ;
	if (*n_str=='-') {
		if (!::is_signed_v<I>) return DfltVal ;
		is_neg = true ;
		n_str++ ;
	}
	if (*n_str=='0') {
		n_str++ ;
		if ( *n_str=='x' || *n_str=='X' ) { n_str++ ; base = 16 ; }
		else                                          base =  8 ;
	}
	for( const char* p=n_str ; *p ; p++ )
		if      ( '0'<=*p && *p<='9' && (*p-'0'   <base) ) { if (::is_same_v<I,bool>) n |= *p!='0' ; else n = (n*base) + (*p-'0'   ) ; }
		else if ( 'a'<=*p && *p<='z' && (*p-'a'+10<base) ) { if (::is_same_v<I,bool>) n  = true    ; else n = (n*base) + (*p-'a'+10) ; }
		else if ( 'A'<=*p && *p<='Z' && (*p-'A'+10<base) ) { if (::is_same_v<I,bool>) n  = true    ; else n = (n*base) + (*p-'A'+10) ; }
		else                                                 return DfltVal ;
	if ( !::is_same_v<I,bool> && is_neg ) n = -n ;
	return n ;
}
#define _MACRO_VAL_STR(x         ) #x                                                         // indirect macro to ensure we get the defined value when arg to MACRO_VAL is a defined macro
#define MACRO_VAL(     macro,dflt) _macro_val_str<decltype(dflt),dflt>(_MACRO_VAL_STR(macro))

static uid_t _get_uid(int fd) {
	struct ::ucred cred    = {}           ;
	socklen_t      cred_sz = sizeof(cred) ;
	if (::getsockopt( fd , SOL_SOCKET , SO_PEERCRED , &cred , &cred_sz )!=0) throw "cannot identify job_exec : "s+::strerror(errno) ;
	return cred.uid ;
}

static uint64_t _now_ms() {
	struct ::timespec now_ts ; ::clock_gettime( CLOCK_MONOTONIC , &now_ts ) ;
	return int64_t(now_ts.tv_sec)*1'000 + now_ts.tv_nsec/1'000'000 ;
}

// kernel stamps are in CLOCK_TAI (the only wall-clock available in ebpf) while Pdate's are in CLOCK_REALTIME
// both differ by a whole number of seconds (37 as of 2026) on hosts where the leap second table is known to the kernel
static int64_t _tai_minus_real_ns() {
	for (;;) {
		struct ::timespec tai1 ; ::clock_gettime( CLOCK_TAI      , &tai1 ) ;
		struct ::timespec real ; ::clock_gettime( CLOCK_REALTIME , &real ) ;
		struct ::timespec tai2 ; ::clock_gettime( CLOCK_TAI      , &tai2 ) ;
		//
		int d1 = tai1.tv_sec - real.tv_sec ; if (tai1.tv_nsec-real.tv_nsec>500'000'000) d1++ ; if (tai1.tv_nsec-real.tv_nsec<-500'000'000) d1-- ;
		int d2 = tai2.tv_sec - real.tv_sec ; if (tai2.tv_nsec-real.tv_nsec>500'000'000) d2++ ; if (tai2.tv_nsec-real.tv_nsec<-500'000'000) d2-- ;
		//
		if (d1==d2) return int64_t(d1)*1'000'000'000 ; // too complex and useless to handle all cases (clocks may not be monotonic etc.)
	}
}

//
// logging
//

static ::string _g_log_name ;
static void _set_log() {
	_g_log_name = "/var/log/open-lmake-"s +::to_string(Version::Ebpf)+".log" ;
	//
	/**/         ::rename( _g_log_name.c_str() , (_g_log_name+".1").c_str()              ) ;
	int log_fd = ::open  ( _g_log_name.c_str() , O_WRONLY|O_TRUNC|O_CREAT , 0644/*mode*/ ) ; if (log_fd<0) throw "cannot open log file : "s+::strerror(errno) ;
	/**/         ::dup2  ( log_fd           , 2                                          ) ;                                                                    // stderr is now log file
	/**/         ::close ( log_fd                                                        ) ;
}

char        _g_log_buf[1024] = {0}     ;
const char* _g_last_log_msg  = nullptr ;
static void _vlog( bool with_errno , bool with_nl , const char* fmt , va_list ap ) {
	static constexpr size_t N = sizeof(_g_log_buf) ;
	//
	int     en        = errno ;
	timeval now_tv    ;         ::gettimeofday(&now_tv,nullptr/*timezone*/)        ;
	tm      now_tm    ;         ::localtime_r(&now_tv.tv_sec,&now_tm)              ;
	char    now_s[32] ;         ::strftime(now_s,sizeof(now_s),"%H:%M:%S",&now_tm) ;
	size_t  i         = 0     ;
	//
	/**/              i               += ::snprintf ( _g_log_buf+i , N-i , "%s.%03d : ",now_s,int(now_tv.tv_usec/1000) ) ; if (i>=N) return ;
	/**/              _g_last_log_msg  =              _g_log_buf+1                                                       ;
	/**/              i               += ::vsnprintf( _g_log_buf+i , N-i , fmt         ,ap                             ) ; if (i>=N) return ;
	if (with_errno) { i               += ::snprintf ( _g_log_buf+i , N-i , " : %s"     ,::strerror(en)                 ) ; if (i>=N) return ; }
	if (with_nl   ) { i               += ::snprintf ( _g_log_buf+i , N-i , "\n"                                        ) ; if (i>=N) return ; }
	::write( 2 , _g_log_buf , i ) ;
}

//                                                                                     with_errno with_nl
static void _log      ( const char* fmt , ... ) { va_list ap ; va_start(ap,fmt) ; _vlog( false   , true , fmt , ap ) ; va_end(ap) ; }
static void _log_errno( const char* fmt , ... ) { va_list ap ; va_start(ap,fmt) ; _vlog( true    , true , fmt , ap ) ; va_end(ap) ; }

//
// utils
//

// When auto-launched, the daemon is started by the first job that needs it, but it then serves all the jobs of the host, whoever runs them.
// So it must retain nothing from its launcher (parent, cwd, stdin/stderr, other fds, cgroup) : else it would be killed when its launcher is cleaned up (e.g. slurm or systemd killing
// all the processes of the cgroup of a job or of a session), the memory of ring buffers would be charged to it and its pipes and dirs would be kept busy.
// stdout is kept as it is used to report to launcher, it is closed as soon as report is done.
static void _detach() {
	pid_t pid = ::fork() ;                                  // launcher may have put us in a new session, forking makes us an orphan that is not a session leader
	if (pid<0 ) throw "cannot fork : "s+::strerror(errno) ;
	if (pid!=0) ::_exit(0) ;                                // exit parent as launcher waits for us
	//
	int rc      = ::chdir( "/"                    ) ; if (rc!=0    ) throw "cannot chdir to / : "s    +::strerror(errno) ;
	int null_fd = ::open ( "/dev/null" , O_RDONLY ) ; if (null_fd<0) throw "cannot open /dev/null : "s+::strerror(errno) ;
	/**/          ::dup2 ( null_fd , 0/*stdin*/   ) ;                                                                                    // keep stdout for synchronization and stderr for reporting
	/**/          ::close( null_fd                ) ;
	#if HAS_CLOSE_RANGE
		rc = ::close_range( 2/*stderr*/+1/*first*/ , ~0u/*last*/ , 0/*flags*/ ) ; if (rc!=0) _log_errno("cannot close inherited fd's") ; // best effort
	#endif
	// leave cgroup (best effort)
	if (::access("/sys/fs/cgroup/cgroup.procs",F_OK)==0) {
		// cgroup v2
		int     fd = ::open( "/sys/fs/cgroup/cgroup.procs" , O_WRONLY|O_CLOEXEC ) ; if (fd<0) _log_errno("cannot open cgroup file to leave cgroup"    ) ;                     // best effort
		ssize_t n  = ::write( fd , "0" , 1 )                                      ; if (n!=1) _log_errno("cannot write to cgroup file to leave cgroup") ;                     // .
		/**/         ::close( fd           )                                      ;
	} else {
		// cgroup v1, XXX> : suppress when cgroup v1 support is no longer required
		::error_code ec  ;
		::error_code ec2 ;
		for( ::filesystem::directory_iterator it{"/sys/fs/cgroup",ec} ; !ec && it!=::filesystem::directory_iterator() ; it.increment(ec) ) {
			if (!it->is_directory(ec2)) continue ;
			int     fd = ::open( (it->path().string()+"/cgroup.procs").c_str() , O_WRONLY|O_CLOEXEC ) ; if (fd<0) _log_errno("cannot open cgroup file to leave cgroup"    ) ; // best effort
			ssize_t n  = ::write( fd , "0" , 1 )                                                      ; if (n!=1) _log_errno("cannot write to cgroup file to leave cgroup") ; // .
			/**/         ::close( fd           )                                                      ;
		}
	}
}

// each running job needs a few fds (connection, ring buffer, dirs of interest), so the default limit would be reached with a few hundreds of jobs
static void _raise_limits() {
	struct rlimit old_rl = {} ;
	// open files
	rlim_t n_open_files = 100+_g_skel->rodata->NJobs*3 ; // 200 : overhead when loading ebpf filter (actually ~140), 3 : ring buf + root_tab + client socket ;
	if (::getrlimit(RLIMIT_NOFILE,&old_rl)!=0) {
		_log_errno("cannot get max number of open files") ;
		return ;
	}
	if (old_rl.rlim_max<n_open_files) {
		_log("reduced number of allowed open files from %u to %u",n_open_files,old_rl.rlim_max) ;
		n_open_files = old_rl.rlim_max ;
	}
	if (old_rl.rlim_cur<n_open_files) {
		struct rlimit new_rl = { .rlim_cur=n_open_files , .rlim_max=::max(old_rl.rlim_max,n_open_files) } ;
		if (::setrlimit(RLIMIT_NOFILE,&new_rl)!=0)
			_log_errno("cannot raise the number of open files from %u to %u",old_rl.rlim_cur,n_open_files) ;
	}
	// memlock
	{	struct rlimit new_rl = { .rlim_cur=RLIM_INFINITY , .rlim_max=RLIM_INFINITY } ;
		if (::setrlimit(RLIMIT_MEMLOCK,&new_rl)!=0)
			_log_errno("cannot raise memlock size") ;
	}
}

// The daemon is suid root : it may be launched by any user, from which it inherits its real uid, its groups (including egid if it is not sgid) and its umask.
// None of them must influence the owner and the mode of what it creates (dir, lock, socket, log), nor let its launcher signal it (umask is fixed at the start of main).
static void _become_root() {
	if (::setgroups(0/*size*/,nullptr/*list*/    )!=0) throw "cannot drop supplementary groups : "s+::strerror(errno) ;
	if (::setresgid(0/*ruid*/,0/*euid*/,0/*suid*/)!=0) throw "cannot set group to root : "s        +::strerror(errno) ;
	if (::setresuid(0/*rgid*/,0/*egid*/,0/*sgid*/)!=0) throw "cannot set user to root : "s         +::strerror(errno) ;
	::umask(022) ;                                                                                                      // caller must not decide who can write to what we create
}

static void _secure_sock_dir() {
	struct stat st ;
	if ( ::lstat(SockDir,&st)!=0                              ) throw "cannot stat "s+SockDir              ;
	if ( !S_ISDIR(st.st_mode)                                 ) throw ""s+SockDir+" is not a dir"          ;
	if ( st.st_uid!=0                                         ) throw ""s+SockDir+" is not owned by root"s ;
	if ( (st.st_mode&07777)!=0755 && ::chmod(SockDir,0755)!=0 ) throw "cannot chmod "s+SockDir             ; // in case it already existed
}

//
// syscalls
//

static constexpr struct ebpf const* EbpfTmpl  = nullptr                                                                        ;
static constexpr size_t             NSyscalls = sizeof(EbpfTmpl->rodata->Syscalls[0])/sizeof(EbpfTmpl->rodata->Syscalls[0][0]) ;

static constexpr bool SyscallsOk = []() {
	//
	bool ok = true ;
	// tracked syscalls
	#define X(   name , kind , d1,p1 , d2,p2 , mod,fl,msk,nf ) if ( long nr=MACRO_VAL(SYS_##name  ,-1L) ; nr>=0 ) ok &= ulong(nr)<NSyscalls ;
	#define X32( name , kind , d1,p1 , d2,p2 , mod,fl,msk,nf ) if ( long nr=MACRO_VAL(SYS32_##name,-1L) ; nr>=0 ) ok &= ulong(nr)<NSyscalls ;
	#define Y(   name                                        ) if ( long nr=MACRO_VAL(SYS_##name  ,-1L) ; nr>=0 ) ok &= ulong(nr)<NSyscalls ;
	#define Y32( name                                        ) if ( long nr=MACRO_VAL(SYS32_##name,-1L) ; nr>=0 ) ok &= ulong(nr)<NSyscalls ;
	EBPF_TRACKED_SYSCALLS  (X)
	EBPF_UNTRACKED_SYSCALLS(Y)
	#if HAS_32
		EBPF_TRACKED_SYSCALLS  (X32)
		EBPF_UNTRACKED_SYSCALLS(Y32)
	#endif
	#undef X
	#undef Y
	#undef X32
	#undef Y32
	return ok ;
} () ;
static_assert( SyscallsOk ) ;

static constexpr ::array<::array<EbpfScEntry,NSyscalls>,1+HAS_32> Syscalls = []() {
	::array<::array<EbpfScEntry,NSyscalls>,1+HAS_32> res = {} ;
	// tracked syscalls
	#define X(  name,kind,d1,p1,d2,p2,mod,fl,msk,nf) if ( long nr=MACRO_VAL(SYS_##name  ,-1L) ; nr>=0 ) res[0][nr] = EBPF_SCE(kind,d1,p1,d2,p2,mod,fl,msk,nf) ;
	#define X32(name,kind,d1,p1,d2,p2,mod,fl,msk,nf) if ( long nr=MACRO_VAL(SYS32_##name,-1L) ; nr>=0 ) res[1][nr] = EBPF_SCE(kind,d1,p1,d2,p2,mod,fl,msk,nf) ;
	#define Y(  name                               ) if ( long nr=MACRO_VAL(SYS_##name  ,-1L) ; nr>=0 ) res[0][nr] = EBPF_SCE(NONE,-1,-1,-1,-1,-1 ,-1,-1 ,-1) ;
	#define Y32(name                               ) if ( long nr=MACRO_VAL(SYS32_##name,-1L) ; nr>=0 ) res[1][nr] = EBPF_SCE(NONE,-1,-1,-1,-1,-1 ,-1,-1 ,-1) ;
	EBPF_TRACKED_SYSCALLS  (X)
	EBPF_UNTRACKED_SYSCALLS(Y)
	#if HAS_32
		EBPF_TRACKED_SYSCALLS  (X32)
		EBPF_UNTRACKED_SYSCALLS(Y32)
	#endif
	#undef X
	#undef Y
	#undef X32
	#undef Y32
	return res ;
} () ;

//
// protocol
//

// the syscall table is shared by all jobs
static void _ebpf_init(struct ebpf* skel) {
	_raise_limits() ;
	// syscall table
	for( uint32_t is_32=0 ; is_32<1+HAS_32 ; is_32++ ) {
		for( uint32_t nr=0 ; nr<NSyscalls ; nr++ )
			skel->rodata->Syscalls[is_32][nr] = Syscalls[is_32][nr] ;
	}
	skel->rodata->NrSymlinkat[false/*is_32*/] = SYS_symlinkat        ;
	skel->rodata->TaiMinusRealNs              = _tai_minus_real_ns() ;
	#if HAS_32
		skel->rodata->NrSymlinkat[true/*is_32*/] = SYS32_symlinkat ;
	#endif
	// mrkr
	skel->rodata->Version = Version::Ebpf ;
}

//
// main
//

// must be created while starting
struct Start {
	Start() {
		::string     lck_name  = get_file_name("lck")                                                      ;
		struct flock lck_start { .l_type=F_WRLCK , .l_whence=SEEK_SET , .l_start=0 , .l_len=1 , .l_pid=0 } ; // first byte is only held during startup
		struct flock lck_run   { .l_type=F_WRLCK , .l_whence=SEEK_SET , .l_start=1 , .l_len=1 , .l_pid=0 } ; // second byte is held during the entire daemon's life
		struct stat  st        ;
		_fd = ::open( lck_name.c_str() , O_RDWR|O_CREAT|O_NOFOLLOW , 0600 ) ; if (_fd<0               ) throw "cannot open lock file : "s+strerror(errno) ;
		/**/                                                                  if (::fstat(_fd,&st)!=0 ) throw "cannot stat lock file"s                    ;
		/**/                                                                  if (!S_ISREG(st.st_mode)) throw "lock file is not a regular file"s          ;
		/**/                                                                  if (st.st_uid!=0        ) throw "lock file is not owned by root"s           ;
		// if another daemon is running, wait for the end of its start up sequence
		for( int i=0 ; i<RingBufBase::Timeout*10 ; i++ ) {
			int rc = ::fcntl(_fd,F_SETLK,&lck_start) ; if ( rc==0                          ) goto Locked                                                               ;
			/**/                                       if ( errno!=EAGAIN && errno!=EACCES ) throw "cannot detect if another daemon is starting : "s+::strerror(errno) ;
			::usleep(100'000) ;
		}
		throw "another daemon is stuck in its start-up sequence"s ;
	Locked :
		int rcr = ::fcntl( _fd , F_SETLK , &lck_run ) ;                                                      // stays acquired until end of process
		if (rcr!=0) {
			if ( errno==EAGAIN || errno==EACCES ) already_running = true ;
			else                                  throw "cannot detect if another daemon is running : "s+::strerror(errno) ;
		}
	}
	void started() {
		struct flock lck { .l_type=F_UNLCK , .l_whence=SEEK_SET , .l_start=0 , .l_len=1 , .l_pid=0 } ;       // first byte is only held during startup
		int          rc  = ::fcntl( _fd , F_SETLK  , &lck )                                          ; if (rc!=0) throw "cannot signal end of start-up : "s+::strerror(errno) ;
	}
	// data
	bool already_running = false ;
private :
	int _fd = -1 ;                                                                                           // stays open until end of process
} ;

// upon destruction, jobs are kept hot (i.e. root tab and ring buf remains allocated) for a few seconds
// as allocating and freeing them costs about 20ms, which is an unacceptable overhead
struct Job {
	struct HotEntry {
		uint64_t             oldest_ms = 0 ;
		::map<EbpfJobId,Job> map       ;                                                             // ordered to use as small job_ids as possible
	} ;
	// statics
	static void s_refresh(uint64_t now_ms=0) {                                                       // make a job cold if there were several hot jobs for 2s or force if now_ms==0
		if (s_hot_free_jobss.empty()            ) return ;
		if (s_refresh_it==s_hot_free_jobss.end()) s_refresh_it = s_hot_free_jobss.begin() ;
		if (now_ms)
			for ( auto sentinel = s_refresh_it ; now_ms-s_refresh_it->second.oldest_ms<=2'000 || s_refresh_it->second.map.size()<=1 ;) {
				s_refresh_it++ ;
				if (s_refresh_it==s_hot_free_jobss.end()) s_refresh_it = s_hot_free_jobss.begin() ;
				if (s_refresh_it==sentinel              ) return ;
			}
		HotEntry& e   = s_refresh_it->second ;
		auto      rit = s_refresh_it         ;
		e.map.erase(::prev(e.map.end())) ;
		e.oldest_ms = now_ms ;                                                                       // remove no more than one entry every 2s for each user
		s_refresh_it++ ;                                                                             // fair repartition between users
		if (e.map.empty()) {
			bool  at_end = s_refresh_it==s_hot_free_jobss.end() ;
			uid_t uid    = at_end ? -1 : s_refresh_it->first    ;                                    // save position
			s_hot_free_jobss.erase(rit) ;                                                            // s_refresh_it may be invalidated
			s_refresh_it = at_end ? s_hot_free_jobss.end() : s_hot_free_jobss.find(uid) ;            // restore position
		}
	}
	// static data
	static ::set<EbpfJobId>                          s_cold_free_ids  ;                              // ordered to use as small job_ids as possible
	static ::unordered_map<uid_t,HotEntry>           s_hot_free_jobss ;
	static ::unordered_map<uid_t,HotEntry>::iterator s_refresh_it     ;
	// cxtors & co
	Job() = default ;
	Job(uid_t uid_) {
		if ( auto it=s_hot_free_jobss.find(uid_) ; it!=s_hot_free_jobss.end() ) {
			::map<EbpfJobId,Job>& hot_free_jobs = it->second.map ;
			*this = ::move(hot_free_jobs.extract(hot_free_jobs.begin()).mapped()) ;
			if (hot_free_jobs.empty()) {
				s_hot_free_jobss.erase(it) ;
				s_refresh_it = s_hot_free_jobss.end() ;
			}
			_reset_ebpf() ;
			if (uid!=uid_) throw "bad user when retrieving job from hot cache"s ;
			return ;
		}
		if (s_cold_free_ids.empty()) {
			s_refresh() ;                                                                            // try to free up an entry from hot cache
			if (s_cold_free_ids.empty()) return ;                                                    // report  an empty job if it cannot be created
		}
		/**/     job_id    = s_cold_free_ids.extract(s_cold_free_ids.begin()).value() ;
		/**/     uid       = uid_                                                     ;
		uint32_t job_id_32 = job_id                                                   ;
		_reset_ebpf() ;
		//
		ring_buf_fd = ::bpf_map_create( BPF_MAP_TYPE_RINGBUF , nullptr/*map_name*/ , 0/*key_size*/ , 0/*value_size*/ , RingBufSz , nullptr/*opts*/ ) ;
		if (ring_buf_fd<0                                                                    ) throw "job "s+::to_string(job_id)+" : cannot create ring buffer"   ;
		if (::bpf_map_update_elem( _g_ring_bufs_fd , &job_id_32 , &ring_buf_fd , BPF_ANY )!=0) throw "job "s+::to_string(job_id)+" : cannot register ring buffer" ;
		//
		LIBBPF_OPTS( bpf_map_create_opts , opts , .map_flags=bpf_map__map_flags(_g_skel->maps.root_tab) ) ;
		root_tab_fd = ::bpf_map_create(
			BPF_MAP_TYPE_HASH
		,	nullptr/*map_name*/
		,	bpf_map__key_size   (_g_skel->maps.root_tab)
		,	bpf_map__value_size (_g_skel->maps.root_tab)
		,	bpf_map__max_entries(_g_skel->maps.root_tab)
		,	&opts
		) ;
		if (root_tab_fd<0                                                                    ) throw "job "s+::to_string(job_id)+" : cannot create root table"   ;
		if (::bpf_map_update_elem( _g_root_tabs_fd , &job_id_32 , &root_tab_fd , BPF_ANY )!=0) throw "job "s+::to_string(job_id)+" : cannot register root table" ;
	}
	Job(Job&& j) { *this = ::move(j) ; }
	~Job() {
		if (!job_id      )                            return ;
		if (root_tab_fd<0) { _bad("no root table" ) ; return ; }
		if (ring_buf_fd<0) { _bad("no ring buffer") ; return ; }
		if ( _hot_free || uid==_g_nobody ) {                                                         // physically destroy, avoid leak between all users mapped to nobody
			uint32_t job_id_32 = job_id ;
			if (::bpf_map_delete_elem( _g_root_tabs_fd , &job_id_32 )!=0) { _bad("cannot unregister root table") ; return ; }
			::close(root_tab_fd) ;
			//
			if (::bpf_map_delete_elem( _g_ring_bufs_fd , &job_id_32 )!=0) { _bad("cannot unregister ring buffer") ; return ; }
			::close(ring_buf_fd) ;
			//
			if (!s_cold_free_ids.insert(job_id).second) { _bad("cannot release job_id") ; return ; }
		} else {                                                                                     // move to s_hot_free_jobs
			_empty_root_tab() ;
			auto      uit_inserted  = s_hot_free_jobss.try_emplace(uid)                       ;
			HotEntry& hot_free_jobs = uit_inserted.first->second                              ;
			auto      it_inserted   = hot_free_jobs.map.try_emplace( job_id , ::move(*this) ) ; if (!it_inserted.second) { errno=EEXIST ; _bad("cannot insert job into hot list") ; return ; }
			if (uit_inserted.second) {
				hot_free_jobs.oldest_ms = _now_ms()              ;
				s_refresh_it            = s_hot_free_jobss.end() ;                                   // iterators may be invalidated
			}
			it_inserted.first->second._hot_free = true ;
		}
	}
	Job& operator=(Job&& j)       {
		ring_buf_fd = j.ring_buf_fd ; j.ring_buf_fd = -1 ;
		root_tab_fd = j.root_tab_fd ; j.root_tab_fd = -1 ;
		job_id      = j.job_id      ; j.job_id      =  0 ;
		uid         = j.uid         ; j.uid         = -1 ;
		return *this ;
	}
	bool operator+() const { return job_id  ; }
	bool operator!() const { return !+*this ; }
private :
	void _empty_root_tab() {
		size_t   key_sz  = ::bpf_map__key_size(_g_skel->maps.root_tab) ;
		::string key     ( 2*key_sz , 0 )                              ;                             // the bits for the keys used as ping-pong
		char*    cur_key = nullptr                                     ;
		for(;;) {                                                                                    // delete elements one by one as there is no helper to clear globally
			char* nxt_key = cur_key==&key[0] ? &key[key_sz] : &key[0]                 ;
			int   rc      = ::bpf_map_get_next_key( root_tab_fd , cur_key , nxt_key ) ; if ( rc!=0 && rc!=-ENOENT ) { errno=-rc ; _bad("cannot list root table keys") ; return ; }
			if (cur_key) {
				int rc = ::bpf_map_delete_elem ( root_tab_fd , cur_key ) ; if (rc!=0) { errno=-rc ; _bad("cannot delete root table element") ; return ; }
			}
			if (rc==-ENOENT) break ;                                                                 // all done
			cur_key = nxt_key ;
		}
	}
	void _reset_ebpf() {
		EbpfJobInfo& job_info = _g_skel->bss->g_job_infos[job_id] ;
		job_info = {} ;                                                                              // reset all fields
		for( size_t i=0 ; i<sizeof(job_info.hash) ;) {
			ssize_t cnt = ::read( _g_random_fd , reinterpret_cast<char*>(&job_info.hash)+i , sizeof(job_info.hash)-i ) ;
			if (cnt<=0) throw "cannot read /dev/urandom : "s+::strerror(errno) ;
			i += cnt ;
		}
	}
	void _bad(::string const& msg) const {                                                           // /!\ cannot throw in dxtor, so log errors and return
		_log_errno(("job "s+::to_string(job_id)+" : "+msg).c_str()) ;
	}
	// accesses
public :
	bool operator==(Job const&  ) const = default ;
	bool operator< (Job const& j) const { return job_id<j.job_id ; }
	// sevices
	void send_reply(int fd) {                                                                        // send the reply plus, on success, the ring buffer fd as an SCM_RIGHTS ancillary message
		Reply reply {
			.job_id  = job_id
		,	.cookie  = _g_skel->bss->g_job_infos[job_id].hash
		} ;
		struct iovec iov {
			.iov_base = &reply
		,	.iov_len  = sizeof(Reply)
		} ;
		char cbuf[CMSG_SPACE(sizeof(int))] {} ;
		struct msghdr   msg {
			.msg_name       = nullptr
		,	.msg_namelen    = 0
		,	.msg_iov        = &iov
		,	.msg_iovlen     = 1
		,	.msg_control    = cbuf
		,	.msg_controllen = sizeof(cbuf)
		,	.msg_flags      = 0
		} ;
		struct cmsghdr* cm = CMSG_FIRSTHDR(&msg) ;
		cm->cmsg_level = SOL_SOCKET            ;
		cm->cmsg_type  = SCM_RIGHTS            ;
		cm->cmsg_len   = CMSG_LEN(sizeof(int)) ;
		::memcpy( CMSG_DATA(cm) , &ring_buf_fd , sizeof(int) ) ;
		//
		ssize_t msg_len = ::sendmsg( fd , &msg , MSG_NOSIGNAL ) ;
		if (msg_len!=ssize_t(sizeof(Reply))) {
			if (msg_len< 0) throw "cannot send reply : "s+::strerror(errno) ;
			if (msg_len==0) throw "did not send reply"s                     ;
			if (msg_len> 0) throw "badly sent reply"s                       ;
		}
	}
	// data
	int       ring_buf_fd = -1 ;
	int       root_tab_fd = -1 ;
	EbpfJobId job_id      =  0 ;
	uid_t     uid         = -1 ;
private :
	bool _hot_free = false ;                                                                         // if true <=> job is stored within s_hot_free_jobs
} ;
::set<EbpfJobId>                               Job::s_cold_free_ids                       ;
::unordered_map<uid_t,Job::HotEntry>           Job::s_hot_free_jobss                      ;
::unordered_map<uid_t,Job::HotEntry>::iterator Job::s_refresh_it = s_hot_free_jobss.end() ;

static int _pr( enum libbpf_print_level lvl , const char* fmt , va_list ap ) {
	#if EBPF_DBG
		if (lvl>LIBBPF_DEBUG) return 0/*-errno*/ ;                                                 // higher lvl means less critical
	#else
		if (lvl>LIBBPF_WARN ) return 0/*-errno*/ ;                                                 // .
	#endif
	_vlog(false/*with_errno*/,false/*with_nl*/,fmt,ap) ;
	return 0/*-errno*/ ;
}
static void _load_ebpf() {
	_log("loading ebpf filter") ;
	::libbpf_set_print(_pr) ;
	struct ::bpf_object_open_opts* opts = nullptr ;
	#if EBPF_DBG
		::string                      log_buf  ( 128<<20/*size*/ , 0/*val*/ ) ;
		struct ::bpf_object_open_opts opts_val = {}                           ; opts_val.sz = sizeof(opts_val) ;
		opts_val.kernel_log_level = 2              ;
		opts_val.kernel_log_buf   = log_buf.data() ;
		opts_val.kernel_log_size  = log_buf.size() ;
		opts                      = &opts_val      ;
	#endif
	//
	_g_skel = ebpf::open(opts) ; if (!_g_skel) throw "cannot open autodep ebpf filter"s ;
	//
	_ebpf_init(_g_skel) ;                                                                          // init constant tables
	//
	int rc = ebpf::load(_g_skel) ;
	#if EBPF_DBG
		::fprintf(stderr,"debug info :\n%s\n",opts->kernel_log_buf) ;
	#endif
	if (rc!=0) throw "cannot load autodep ebpf filter : "s+strerror(-rc) ;
	//
	rc = ebpf::attach(_g_skel) ;
	#if EBPF_DBG
		::fprintf(stderr,"debug info :\n%s\n",opts->kernel_log_buf) ;
	#endif
	if (rc!=0) throw "cannot attach autodep ebpf filter : "s+strerror(-rc) ;
	//
	_g_ring_bufs_fd = ::bpf_map__fd(_g_skel->maps.ring_bufs) ; if (_g_ring_bufs_fd<0) throw "cannot open autodep ebpf filter ring buffer map"s ;
	_g_root_tabs_fd = ::bpf_map__fd(_g_skel->maps.root_tabs) ; if (_g_root_tabs_fd<0) throw "cannot open autodep ebpf filter root table map"s  ;
	//
	if ( _g_skel->rodata->NJobs  > (uint64_t)1<<(sizeof(EbpfJobId )*8) ) throw "too many job ids"s       ;
	if ( _g_skel->rodata->NRoots > (uint64_t)1<<(sizeof(EbpfRootId)*8) ) throw "too many roots per job"s ;
	//
	for( size_t i=1 ; i<_g_skel->rodata->NJobs ; i++ ) Job::s_cold_free_ids.insert(EbpfJobId(i)) ; // do not use 0 as it is reserved as sentinel
	_log("done") ;
}

static const char* _g_exe = nullptr ;

[[noreturn]] static void _usage() {
	::fprintf( stderr , "usage : %s [lmake|test]\n" , _g_exe                                                                              ) ;
	::fprintf( stderr , "without argument            : runs forever as a daemon, useful to start it from systemctl\n"                     ) ;
	::fprintf( stderr , "with test as first argument : just run the auto-test and exit, useful for sanity check\n"                        ) ;
	::fprintf( stderr , "with lmake as first argument: it exits after a few minutes of inactivity, only useful for open-lmake internal\n" ) ;
	::exit(2) ;
}

void self_test() ;

static uid_t _get_nobody() {
	int     fd      = ::open( "/proc/sys/kernel/overflowuid" , O_RDONLY ) ; if ( fd<0                               ) return 65534 ;
	char    buf[20] {}                                                    ;
	ssize_t cnt     = ::read( fd , buf , sizeof(buf) )                    ; if ( cnt<0 || cnt>=ssize_t(sizeof(buf)) ) return 65534 ;
	long    n       =  atol(buf)                                          ; if ( !n                                 ) return 65534 ;
	return n ;
}

int main( int argc , char* argv[] ) {
	::string err_msg ;
	_g_exe = argv[0] ;
	try {
		if      (                        argc> 2       ) _usage() ;
		else if (                        argc<=1       ) {}
		else if ( ::string arg=argv[1] ; arg =="lmake" ) _g_for_lmake = true ;
		else if (                        arg =="test"  ) _g_for_test  = true ;
		else                                             _usage() ;
		//
		/**/               _become_root() ;
		if (!_g_for_test ) _set_log    () ;
		if ( _g_for_lmake) _detach     () ;
		//
		_g_random_fd = ::open( "/dev/urandom" , O_RDONLY ) ; if (_g_random_fd<0) throw "cannot open /dev/urandom"s ;
		_g_nobody    = _get_nobody()                       ;
		//
		::filesystem::create_directories(SockDir) ;
		_secure_sock_dir() ;
		//
		Start start ;
		if (start.already_running) {
			_log("daemon already running") ;
			::fclose(stdout) ;                                                                                                                // close stdout when ready to accept connections
			return 0 ;
		}
		_load_ebpf() ;
		//
		self_test() ;
		if (_g_for_test) return 0 ;
		//
		::string           master_sock   = get_sock_name()     ;
		const char*        master_sock_c = master_sock.c_str() ;
		struct sockaddr_un addr          = {}                  ; addr.sun_family = AF_UNIX ; ::strncpy( addr.sun_path , master_sock_c , sizeof(addr.sun_path)-1 ) ;
		//
		int master_fd = ::socket( AF_UNIX , SOCK_STREAM|SOCK_CLOEXEC , 0/*protocol*/ ) ; if (master_fd<0) { _log_errno("cannot create socket") ; goto Err ; }
		//
		/**/::unlink( master_sock_c                                    )     ;                                                                // best effort
		if (::bind  ( master_fd , (struct sockaddr*)&addr,sizeof(addr) )!=0) { _log_errno("cannot bind %s"     ,master_sock_c) ; goto Err ; }
		/**/::chmod ( master_sock_c , 0666                             )     ;                                                                // best effort, allow unprivileged jobs
		if (::listen( master_fd , 64                                   )!=0) { _log_errno("cannot listen on %s",master_sock_c) ; goto Err ; }
		_log("listening on %s",master_sock_c) ;
		start.started() ;
		::fclose(stdout) ;                                           // close stdout when ready to accept connections
		//
		int                      ep_fd            = ::epoll_create1(EPOLL_CLOEXEC) ; if (ep_fd<0) throw "cannot create epoll fd"s ;
		uint64_t                 live_ms          = 0                              ;
		bool                     wait_first_event = _g_for_lmake                   ;
		::vector<::epoll_event>  events           ;
		::unordered_map<int,Job> jobs             ;
		//
		{	::epoll_event e { .events=EPOLLIN , .data{.fd=master_fd} } ;
			if (::epoll_ctl(ep_fd,EPOLL_CTL_ADD,master_fd,&e)!=0) throw "cannot add master event to epoll fd"s ;
		}
		events.push_back({}) ;
		for(;;) {
			int n_events = ::epoll_wait( ep_fd , events.data() , events.size() , 2'000 ) ;
			if (n_events<0) {
				if (errno==EINTR) continue ;                         // XXX : this should not be necessary (seems to be linked to ring_fd being closed in IoUring::IoUring with !activate)
				throw "cannot wait epoll fd : "s+::strerror(errno) ;
			}
			uint64_t now_ms = _now_ms() ;
			if      ( n_events || !jobs.empty()                                          ) live_ms = now_ms ;
			else if ( !wait_first_event && _g_for_lmake && now_ms-live_ms>LmakeTimeoutMs ) break ;
			Job::s_refresh(now_ms) ;
			//
			int events_sz = events.size() ;
			for( int i=0 ; i<n_events ; i++ ) {
				::epoll_event const& event = events[i] ;
				if (event.data.fd==master_fd) {
					int    job_fd      = ::accept4( master_fd , nullptr/*addr*/,nullptr/*addrlen*/ , SOCK_CLOEXEC ) ; if (job_fd<0           ) { _log_errno("cannot connect client") ; continue ; }
					::pair it_inserted = jobs.try_emplace( job_fd , _get_uid(job_fd) )                              ; if (!it_inserted.second)   throw "cannot insert job in book-keeping"s ;
					Job&   job         = it_inserted.first->second                                                  ;
					if (!job) {
						_log_errno("no more job id") ;
						jobs.erase(job_fd) ;                         // undo what is already done
						::close   (job_fd) ;                         // .
						continue ;
					}
					//
					::epoll_event e { .events=EPOLLIN , .data{.fd=job_fd} } ;
					if (::epoll_ctl( ep_fd , EPOLL_CTL_ADD , job_fd , &e )!=0) throw "cannot add new job to epoll"s ;
					job.send_reply(job_fd) ;
					events_sz++ ;
					wait_first_event = false ;
				} else {
					auto it = jobs.find(event.data.fd)                                       ; if (it==jobs.end()) throw "cannot retreive job in book-keeping"s ;
					int  rc = ::epoll_ctl( ep_fd , EPOLL_CTL_DEL , event.data.fd , nullptr ) ; if (rc!=0         ) throw "cannot remove done job from epoll"s   ;
					::close(event.data.fd) ;
					events_sz-- ;
					jobs.erase(it) ;
				}
			}
			events.resize(events_sz) ;
		}
	}
	catch (::string    const& e) { err_msg = e        ; goto Err ; }
	catch (::exception const& e) { err_msg = e.what() ; goto Err ; }
	_log("done") ;
	return 0 ;
Err :
	if ( _g_for_lmake || _g_for_test ) {
		err_msg += '\n' ;
		if (_g_for_lmake) {
			err_msg += "more details in : " ;
			err_msg += _g_log_name          ;
			err_msg += '\n'                 ;
		}
		::write( 1/*stdout*/ , err_msg.c_str() , err_msg.size() ) ;  // in case we are not detached yet
	}
	return 1 ;
}

//
// self test : check all hooks are activated in ebpf filter
//

struct Consumer {
private :
	void _handle_hdr(EbpfEventHdr const& hdr) {
		if      (hdr.kind< EBPF_HAS_DATA         ) {}
		else if (hdr.file_kind==EBPF_FILE_UNKNOWN) n_unsolved++ ;
		else                                       n_solved++   ;
	}
public :
	void handle_event( ThreadCtx const& ctx , EbpfEventHdr const& hdr , ::string const& /*path*/ ) {
		_handle_hdr(ctx.dst_hdr) ;
		_handle_hdr(hdr        ) ;
	}
	// data
	int n_solved   = 0 ;
	int n_unsolved = 0 ;
} ;

struct IoUring {
	static constexpr long QueueSz = 16 ;
	template<class T> static T* s_map( size_t sz , int fd , off_t off ) {
		return static_cast<T*>(::mmap( nullptr , sz , PROT_READ|PROT_WRITE , MAP_SHARED|MAP_POPULATE , fd , off )) ;
	}
	// cxtors & co
	IoUring(bool activate) {
		// always check for io_uring availability, so event count is correct
		::io_uring_params params = {} ; params.flags |= IORING_SETUP_SQPOLL ; params.sq_thread_idle = 0 ;
		//
		ring_fd = ::syscall( SYS_io_uring_setup , QueueSz , &params ) ; if (ring_fd<0) throw "cannot setup io_uring : "s+::strerror(errno) ;
		if (!activate) {
			::close(ring_fd) ;
			ring_fd = -1 ;
			return ;
		}
		sq_ring_sz = params.sq_off.array + params.sq_entries*sizeof(uint32_t)           ;
		sqe_sz     = params.sq_entries*sizeof(::io_uring_sqe)                           ;
		sq_ptr     = s_map<char          >( sq_ring_sz , ring_fd , IORING_OFF_SQ_RING ) ; if (sq_ptr==MAP_FAILED) throw "cannot map io_uring"s         ;
		sqes       = s_map<::io_uring_sqe>( sqe_sz     , ring_fd , IORING_OFF_SQES    ) ; if (sqes  ==MAP_FAILED) throw "cannot map io_uring entries"s ;
		sq_tail    =  reinterpret_cast<uint    *>( sq_ptr + params.sq_off.tail      )   ;
		sq_array   =  reinterpret_cast<uint    *>( sq_ptr + params.sq_off.array     )   ;
		sq_flags   =  reinterpret_cast<uint32_t*>( sq_ptr + params.sq_off.flags     )   ;
		ring_mask  = *reinterpret_cast<uint    *>( sq_ptr + params.sq_off.ring_mask )   ;
	}
	~IoUring() {
		if (ring_fd>=0) {
			::munmap( sqes   , sqe_sz     ) ;
			::munmap( sq_ptr , sq_ring_sz ) ;
			::close ( ring_fd             ) ;
		}
	}
	// services
	void submit( uint8_t op , int fd1 , const char* addr1 , int opt1=-1 , const char* opt2=nullptr , uint32_t flags=-1 , const char* addr3=nullptr ) {
		uint            tail = *sq_tail   ; if ((tail&ring_mask)!=tail) throw "queue is too short"s ;
		::io_uring_sqe& sqe  = sqes[tail] ; sqe = {} ;
		//
		/**/                     sqe.flags      = IOSQE_ASYNC|IOSQE_IO_LINK ; // ensure ordered execution
		/**/                     sqe.opcode     =       op                  ;
		/**/                     sqe.fd         =       fd1                 ;
		/**/                     sqe.addr       = ulong(addr1)              ;
		if (opt1 !=-1          ) sqe.len        =       opt1                ; // not all fields are necessary for all opcodes
		if (opt2 !=nullptr     ) sqe.addr2      = ulong(opt2 )              ; // .
		if (flags!=uint32_t(-1)) sqe.open_flags =       flags               ; // .
		if (addr3!=nullptr     ) sqe.addr3      = ulong(addr3)              ; // .
		//
		sq_array[tail] = tail ;
		__atomic_store_n( sq_tail , tail+1 , __ATOMIC_RELEASE ) ;
		n_reqs++ ;
	}
	void flush() {
		if (__atomic_load_n(sq_flags,__ATOMIC_ACQUIRE)&IORING_SQ_NEED_WAKEUP) ::syscall( SYS_io_uring_enter , ring_fd , 0/*to_submit*/ , 0/*min_complete*/ , IORING_ENTER_SQ_WAKEUP , nullptr , 0 ) ;
		int rc = ::syscall( SYS_io_uring_enter, ring_fd , 0/*to_submit*/ , n_reqs , IORING_ENTER_GETEVENTS , nullptr , 0 ) ; if (rc<0) throw "cannot wait fo io_uring to complete"s ;
	}
	// data
	int             ring_fd    = -1      ;
	size_t          sq_ring_sz = 0       ;
	size_t          sqe_sz     = 0       ;
	char          * sq_ptr     = nullptr ;
	::io_uring_sqe* sqes       = nullptr ;
	uint          * sq_tail    = nullptr ;
	uint          * sq_array   = nullptr ;
	uint32_t      * sq_flags   = nullptr ;
	uint            ring_mask  = 0       ;
	uint            n_reqs     = 0       ;
} ;

// goal of self test is to ensure all ebpf hooks are actually attached
Consumer tracee(::string dir_name={}) {
	bool work = !dir_name.empty() ;
	//
	Consumer res ;
	//
	if (work) RingBufBase::s_start_job() ;
	//
	int                dfd           = -1                 ;
	::string           abs_f         = dir_name+"/f"      ;
	const char*        abs_f_c       = abs_f.c_str()      ;
	char               arg0[2]       = "f"                ;
	char*              args[2]       = { arg0 , nullptr } ;
	char*              env [1]       = {        nullptr } ;
	::string           abs_g         = dir_name+"/g"      ;
	const char*        abs_g_c       = abs_g.c_str()      ;
	::string           abs_d         = dir_name+"/d"      ;
	const char*        abs_d_c       = abs_d.c_str()      ;
	struct file_handle fh            {}                   ;
	int                mid           ;
	struct open_how    how           {}                   ; how.flags = O_RDONLY ;
	::string           abs_l         = dir_name+"/l"      ;
	const char*        abs_l_c       = abs_l.c_str()      ;
	char               buf[100]      ;
	struct stat        st            ;
	struct statx       stx           ;
	struct statfs      stfs          ;
	struct utimbuf     utb           {}                   ;
	struct timeval     tv[2]         {}                   ;
	struct timespec    ts[2]         {}                   ;
	char               v[]           = "value"            ;
	bool               io_uring_done = false              ;
	//
	// This sequence leaks some fd's but we do not care as we are in an isolated process that will die shortly
	// XXX! : find a way to check fexit/security_inode_copy_up (difficult because we need to run in /run to be isolated and overlay is not supported on top of tmpfs)
	// - create a namespace with ::unshare(CLONE_NEWNS)
	// - make / private     with ::mount  ( nullptr   , "/"                          , nullptr   , MS_REC|MS_PRIVATE , nullptr                              )
	// - create an overlay  with ::mount  ( "overlay" , (dir_name+"/merged").c_str() , "overlay" , 0                 , "upperdir=...,lowerdir=...,work=..." )
	// - create a file in lower
	// - open it WRONLY in merged
	//
	if (work) { dfd = ::open( dir_name.c_str() , O_DIRECTORY ) ; if (dfd<0) throw "cannot create dir "s+dir_name +" : "+::strerror(errno) ; }
	else        res.n_solved += 1 ;
	//
	if (work) ::creat              (       abs_f_c , 0666                                       ) ; else res.n_solved   += 1 ;
	if (work) ::access             (       abs_f_c , X_OK                                       ) ; else res.n_solved   += 1 ;
	if (work) ::faccessat          (       dfd,"f" , X_OK         , 0                           ) ; else res.n_solved   += 1 ;
	if (work) ::chdir              (       abs_f_c                                              ) ; else res.n_unsolved += 1 ;
	if (work) ::chmod              (       abs_f_c , 0660                                       ) ; else res.n_solved   += 1 ;
	if (work) ::fchmodat           (       dfd,"f" , 0666         , 0                           ) ; else res.n_solved   += 1 ;
	if (work) ::execve             (       abs_f_c , args         , env                         ) ; else res.n_unsolved += 1 ;
	if (work) ::execveat           (       dfd,"f" , args         , env         , 0             ) ; else res.n_unsolved += 1 ;
	if (work) ::link               (       abs_f_c , abs_g_c                                    ) ; else res.n_solved   += 2 ;
	if (work) ::unlink             (       abs_g_c                                              ) ; else res.n_solved   += 1 ;
	if (work) ::linkat             (       dfd,"f" , dfd,"g"      , 0                           ) ; else res.n_solved   += 2 ;
	if (work) ::unlinkat           (       dfd,"g" , 0                                          ) ; else res.n_solved   += 1 ;
	if (work) ::mkdir              (       abs_d_c , 0777                                       ) ; else res.n_solved   += 1 ;
	if (work) ::rmdir              (       abs_d_c                                              ) ; else res.n_solved   += 1 ;
	if (work) ::mkdirat            (       dfd,"d" , 0777                                       ) ; else res.n_solved   += 1 ;
	if (work) ::rmdir              (       abs_d_c                                              ) ; else res.n_solved   += 1 ;
	if (work) ::mknod              (       abs_g_c , S_IFREG|0666 , 0                           ) ; else res.n_solved   += 1 ;
	if (work) ::unlink             (       abs_g_c                                              ) ; else res.n_solved   += 1 ;
	if (work) ::mknodat            (       dfd,"g" , S_IFREG|0666 , 0                           ) ; else res.n_solved   += 1 ;
	if (work) ::unlinkat           (       dfd,"g" , 0                                          ) ; else res.n_solved   += 1 ;
	if (work) ::name_to_handle_at  (       dfd,"f" , &fh          , &mid        , 0             ) ; else res.n_solved   += 1 ;
	if (work) ::open               (       abs_f_c , O_RDONLY                                   ) ; else res.n_solved   += 1 ;
	if (work) ::openat             (       dfd,"f" , O_RDONLY                                   ) ; else res.n_solved   += 1 ;
	if (work) ::syscall(SYS_openat2,       dfd,"f" , &how         , sizeof(how)                 ) ; else res.n_solved   += 1 ;
	if (work) ::symlink            ( "f" , abs_l_c                                              ) ; else res.n_solved   += 1 ;
	if (work) ::unlink             (       abs_l_c                                              ) ; else res.n_solved   += 1 ;
	if (work) ::symlinkat          ( "g" , dfd,"l"                                              ) ; else res.n_solved   += 1 ;
	if (work) ::readlink           (       abs_l_c , buf          , sizeof(buf)                 ) ; else res.n_solved   += 1 ;
	if (work) ::readlinkat         (       dfd,"l" , buf          , sizeof(buf)                 ) ; else res.n_solved   += 1 ;
	if (work) ::rename             (       abs_f_c , abs_g_c                                    ) ; else res.n_solved   += 2 ;
	if (work) ::renameat           (       dfd,"g" , dfd,"f"                                    ) ; else res.n_solved   += 2 ;
	if (work) ::renameat2          (       dfd,"f" , dfd,"g"      , 0                           ) ; else res.n_solved   += 2 ;
	if (work) ::stat               (       abs_l_c , &st                                        ) ; else res.n_solved   += 2 ;
	if (work) ::lstat              (       abs_l_c , &st                                        ) ; else res.n_solved   += 1 ;
	if (work) ::fstatat            (       dfd,"l" , &st          , 0                           ) ; else res.n_solved   += 1 ; // only +1 as access to l is cached
	if (work) ::statx              (       dfd,"l" , 0            , 0           , &stx          ) ; else res.n_solved   += 1 ; // .
	if (work) ::statfs             (       abs_g_c , &stfs                                      ) ; else res.n_solved   += 1 ;
	if (work) ::truncate           (       abs_g_c , 0                                          ) ; else res.n_solved   += 1 ;
	if (work) ::utime              (       abs_g_c , &utb                                       ) ; else res.n_solved   += 1 ;
	if (work) ::utimes             (       abs_g_c , tv                                         ) ; else res.n_solved   += 1 ;
	if (work) ::utimensat          (       dfd,"g" , ts           , 0                           ) ; else res.n_solved   += 1 ;
	if (work) ::setxattr           (       abs_g_c , "user.name"  , v           , sizeof(v) , 0 ) ; else res.n_solved   += 1 ;
	if (work) ::getxattr           (       abs_g_c , "user.name"  , v           , sizeof(v)     ) ; else res.n_solved   += 1 ;
	if (work) ::listxattr          (       abs_g_c , v            , sizeof(v)                   ) ; else res.n_solved   += 1 ;
	if (work) ::removexattr        (       abs_g_c , "user.name"                                ) ; else res.n_solved   += 1 ;
	if (work) ::lsetxattr          (       abs_l_c , "user.name"  , v           , sizeof(v) , 0 ) ; else res.n_solved   += 1 ;
	if (work) ::lgetxattr          (       abs_l_c , "user.name"  , v           , sizeof(v)     ) ; else res.n_solved   += 1 ;
	if (work) ::llistxattr         (       abs_l_c , v            , sizeof(v)                   ) ; else res.n_solved   += 1 ;
	if (work) ::lremovexattr       (       abs_l_c , "user.name"                                ) ; else res.n_solved   += 1 ;
	if (work) ::unlink             (       abs_l_c                                              ) ; else res.n_solved   += 1 ;
	//
	try {
		IoUring uring { work } ;
		//
		if (work) uring.submit( IORING_OP_OPENAT    , dfd,"g"  , 0           , 0                             , O_RDONLY ) ; else res.n_solved += 1 ;
		if (work) uring.submit( IORING_OP_OPENAT2   , dfd,"g"  , sizeof(how) , reinterpret_cast<char*>(&how)            ) ; else res.n_solved += 1 ;
		if (work) uring.submit( IORING_OP_MKDIRAT   , dfd,"d"  , 0777                                                   ) ; else res.n_solved += 1 ;
		if (work) uring.submit( IORING_OP_STATX     , dfd,"g"  , STATX_SIZE  , reinterpret_cast<char*>(&stx)            ) ; else res.n_solved += 1 ;
		if (work) uring.submit( IORING_OP_SYMLINKAT , dfd,"g"  , -1          , "l"                                      ) ; else res.n_solved += 1 ;
		if (work) uring.submit( IORING_OP_LINKAT    , dfd,"g"  , dfd         , "g2"                                     ) ; else res.n_solved += 2 ;
		if (work) uring.submit( IORING_OP_RENAMEAT  , dfd,"g2" , dfd         , "g3"                                     ) ; else res.n_solved += 2 ;
		if (work) uring.submit( IORING_OP_UNLINKAT  , dfd,"g3"                                                          ) ; else res.n_solved += 1 ;
		#if HAS_IO_URING_XATTR //!                                                            flags
			if (work) uring.submit( IORING_OP_SETXATTR , AT_FDCWD,"user.name" , sizeof(v) , v ,  0 , abs_g_c ) ; else res.n_solved += 1 ;
			if (work) uring.submit( IORING_OP_GETXATTR , AT_FDCWD,"user.name" , sizeof(v) , v , -1 , abs_g_c ) ; else res.n_solved += 1 ;
		#endif
		if (work) uring.submit( IORING_OP_OPENAT , dfd,"io_uring_done" , 0 , 0 , O_WRONLY|O_CREAT|O_TRUNC ) ; else res.n_solved += 1 ;
		//
		if (work) uring.flush() ;
		if (work) ::fstatat( dfd,"io_uring_done" , &st , 0 ) ; else res.n_solved += 1 ;
		if (work) io_uring_done = true ;
	} catch (::string const&) {}                                                                                               // if io_uring is not supported, ignore
	if ( work && io_uring_done && !S_ISREG(st.st_mode) ) throw "io_uring not flushed"s ;
	//
	return res ;
}

void self_test() {
	::string msg ;
	_log("running self-test") ;
	::string dir_name    = get_file_name("test_dir") ;
	Job      job         { _g_nobody }               ;
	int      ring_buf_fd = ::dup(job.ring_buf_fd)    ;
	Reply reply {
		.job_id  = job.job_id
	,	.cookie  = _g_skel->bss->g_job_infos[job.job_id].hash
	} ;
	RingBuf<Consumer> ring_buf { reply , ring_buf_fd , EBPF_MAGIC_F_FORBIDDEN_OK } ;                                              // ensure nor signal sent as we are root and this is dangerous
	//
	try                          { ::filesystem::remove_all(dir_name) ;                  }
	catch (::exception const& e) { throw "cannot remove dir "s+dir_name+" : "+e.what() ; }
	if (::mkdir( dir_name.c_str() , 0755 )!=0) throw "cannot make dir "s+dir_name ;
	//
	EbpfRootId rid = EBPF_ROOT_ID_TRACKED ;
	/**/                                                               ring_buf.add_root( "" , rid ) ;                            // </>
	for( ::string d=dir_name ; d.size()>1 ; d.resize(d.rfind('/')) ) { ring_buf.add_root( d  , rid ) ; rid = EBPF_ROOT_ID_EXT ; }
	//
	if ( pid_t child=::fork() ; !child ) {                                                                                        // in child
		try                       { tracee(dir_name) ;                             }
		catch (::string const& e) { _log("from tracee : %s",e.c_str()) ; exit(1) ; }
		::exit(0) ;
	} else {                                                                                                                      // in parent
		if (child<0) throw "cannot spawn tracee"s ;
		//
		int           pfd   = (int)syscall( SYS_pidfd_open , child , 0/*flags*/ )            ; if (pfd<0) throw "cannot watch tracee"s      ;
		int           fd    = ::epoll_create1(EPOLL_CLOEXEC)                                 ; if (fd <0) throw "cannot create epoll"s      ;
		::epoll_event event { .events=EPOLLIN , .data={} }                                   ;
		int           rc    = ::epoll_ctl( fd , EPOLL_CTL_ADD , ring_buf.epoll_fd , &event ) ; if (rc!=0) throw "cannot epoll ring buffer"s ;
		/**/          rc    = ::epoll_ctl( fd , EPOLL_CTL_ADD , pfd               , &event ) ; if (rc!=0) throw "cannot epoll tracee"s      ;
		//
		for (;;) {
			int cnt = ::epoll_wait( fd , &event , 1/*maxevents*/ , 2000/*timeout*/ ) ;                                            // normally takes ~20ms
			if (cnt< 0            ) throw "cannot epoll : "s+::strerror(errno) ;
			if (cnt==0            ) throw "timeout"s                           ;
			try                       { ring_buf.consume() ;  }
			catch (::string const& e) { throw "panic : "s+e ; }
			if ( ::waitpid( child , nullptr/*wstatus*/ , WNOHANG ) > 0 ) break ;
		}
		ring_buf.finalize() ;
	}
	Consumer expected = tracee() ;
	bool     bad      = false    ;
	if (ring_buf.consumer.n_solved  !=expected.n_solved  ) { _log("bad solved event count : expected %d, received %d"  ,expected.n_solved  ,ring_buf.consumer.n_solved  ) ; bad = false ; }
	if (ring_buf.consumer.n_unsolved!=expected.n_unsolved) { _log("bad unsolved event count : expected %d, received %d",expected.n_unsolved,ring_buf.consumer.n_unsolved) ; bad = false ; }
	if (bad                                              )   throw "self-test failed"s ;
	_log("done") ;
}
