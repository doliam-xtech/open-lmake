// This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
// Copyright (c) 2023-2026 Doliam
// This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
// This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

// BPF program for the ebpf autodep method.
// It observes file accesses of the traced process sub-trees, including those done through io_uring (which bypass syscalls).
//
// Everything is captured in the kernel when the access occurs, so that the consumer (ebpf.cc) never has to look at the disk to understand what happened :
// - hooks called during the syscall capture what the kernel has resolved : the path, the file info before any modification and the traversed symlinks
// - the syscall is closed at exit by an End event which carries what is necessary to interpret the captures
// - if a path could not be resolved (the syscall failed), it is reported as provided by the user together with the dir it is relative to
// Files that can be neither deps nor targets (i.e. not lying in the repo nor in a source dir) are filtered out here, they are 90% of the accesses.
//
// Hooks are chosen to be as stable as possible :
// - tracepoints (sys_enter, sys_exit, sched_process_fork, sched_process_exit, task_newtask)
// - LSM entry points (security_*), they are global functions called from all the paths we are interested in and they are passed already resolved objects
// - filename_lookup might be inlined, if it is the case, we only lose perf (as userland has to rebuild real path) but accesses are still reported
// - io_uring handlers (io_openat2, ...), they are called through a table, hence they cannot be inlined
// As none of the functions has a guaranteed interface, the daemon checks at start-up that each of them actually fires (cf. ebpf_daemon.cc).
//
// No lock is necessary :
// - the state of a syscall in progress is held in a task storage, only accessed by the task itself, so there is no concurrency (and this is robust to preemption)
// - events are built in this storage and copied to the ring buffer, which is multi-producer
// - the overflow bit needs no atomic operations, it is only set and read independently, so volatile is enough

// stupid conventions need a transcription from uname -m (here in the form of TARGET_ARCH_xxx) to __TARGET_ARCH_xxx defines understood by bpf/bpf_tracing.h
#if defined(TARGET_ARCH_x86_64)
	#define __TARGET_ARCH_x86
#elif defined(TARGET_ARCH_i386)
	#error "unsupported architecture i386"
#elif defined(TARGET_ARCH_aarch64)
	#define __TARGET_ARCH_arm64
#elif defined(TARGET_ARCH_arm)
	#define __TARGET_ARCH_arm
#elif defined(TARGET_ARCH_s390x) || defined(TARGET_ARCH_s390)
	#define __TARGET_ARCH_s390
#else
	#error "unsupported architecture"
#endif

#include "vmlinux.h" // must precede standard includes

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <linux/errno.h>
#include <linux/unistd.h> // for __NR_* macros

#include "syscall_tab.h"

typedef __u8          uint8_t  ;
typedef __u16         uint16_t ;
typedef __u32         uint32_t ;
typedef __u64         uint64_t ;
typedef unsigned int  uint     ;
typedef unsigned long ulong    ;

#include "ebpf_event.h"

#define N_JOBS         4096
#define N_ROOTS        4096
#define WALK_MAX_DEPTH  256 // the kernel puts no limit on depth, paths deeper than that make the job untrustable
typedef EbpfJobId  JobId  ;
typedef EbpfRootId RootId ;

char LICENSE[] SEC("license") = "GPL" ; // required to use GPL-only helpers

#define IO_WORKER    0x10 // task is an io_uring worker
#define ERESTART_MIN 512  // from 512 to 516, the syscall will be restarted
#define ERESTART_MAX 516

#define N_SYSCALLS 512 // all handled syscalls must be less than this

#define HAS_STAMPS bpf_core_enum_value_exists(enum bpf_func_id,BPF_FUNC_ktime_get_tai_ns)

// intitialized at startup by daemon
const volatile uint64_t    Version                             = 0       ; // to ensure jobs connect to the right filter
const volatile EbpfScEntry Syscalls   [(1+HAS_32)][N_SYSCALLS] = {{0}}   ; // 0 if syscall is not tracked
const volatile int         NrSymlinkat[(1+HAS_32)]             = {0  }   ;
const volatile uint32_t    NJobs                               = N_JOBS  ;
const volatile uint32_t    NRoots                              = N_ROOTS ;
const volatile int64_t     TaiMinusRealNs                      = 0       ; // in s, set by daemon, offset between TAI (as given by kernel) and real-time (as provided to userland)

//
// globals
//

EbpfJobInfo g_job_infos[N_JOBS] ;

//
// maps
//

struct RingBuf {                                          // template describing the per-job ring buffers stored in ring_bufs
	__uint( type        , BPF_MAP_TYPE_RINGBUF ) ;
	__uint( max_entries , RING_BUF_SZ          ) ;        // actual size is decided by the daemon
} ring_buf SEC(".maps") ;
struct {                                                  // job_id -> that job's ring buffer, so a consumer never sees another job's (possibly another user's) accesses
	__uint ( type        , BPF_MAP_TYPE_ARRAY_OF_MAPS ) ;
	__uint ( max_entries , N_JOBS                     ) ;
	__type ( key         , uint32_t                   ) ;
	__array( values      , struct RingBuf             ) ;
} ring_bufs SEC(".maps") ;

typedef enum {
	LNK_LAST_TGT_TRACKED = 1<<0                       // pessimistic ; last link target was tracked
,	LNK_SEEN             = 1<<1                       // pessimistic ; a link was followed during path resolution
,	LNK_SEEN_TGT_TRACKED = 1<<2                       // pessimistic ; a tracked link was followed during path resolution
} LastLnkTgtFlag ;
typedef struct {
	void*   dentry       ;                            // dentry of last captured access by _capture_solved
	uint8_t lnk_flags    ;                            // enum LastLnkTgtFlag
	bool    dst_reported ;                            // true if dest has already been reported
	uint8_t in_io_uring  ;                            // 0 : not in io_uring, 1 : enter, 2 : exit
	bool    is_overlay   ;                            // true if an overlay access has been seen, may be pessimistic
	bool    need_stop    ;
} Access ;
typedef struct {                                      // valid   |
	bool      is_tracer       ;                       // always  | true for tracer that launches job
	JobId     job_id          ;                       // always  |
	void*     dentry_path_res ;                       // !tracer | dentry of last symlink access emitted during path resolution
	void*     dentry_open     ;                       // !tracer | dentry of last file open in on_file_open
	bool      kernel          ;                       // !tracer | true for threads executing io_uring reqs
	bool      disabled        ;                       // !tracer | autodep is disabled for this thread (not inherited)
	Access    access          ;                       // access  |
	uint16_t  file_end        ;                       //         | really belong to ev, but need not be sent to userland, len of file name in ev
	EbpfEvent ev              ;                       //         | event being built, off-stack as it is large
} Task ;
struct {                                              // state of the traced threads
	__uint( type      , BPF_MAP_TYPE_TASK_STORAGE ) ;
	__uint( map_flags , BPF_F_NO_PREALLOC         ) ;
	__type( key       , int                       ) ;
	__type( value     , Task                      ) ;
} tasks SEC(".maps") ;

typedef struct {
	struct dentry* dentry     ;
	EbpfHash       hash       ;
	EbpfRootId     root_id    ;
	bool           is_overlay ;
} RootInfo ;
typedef struct {
	__uint( type        , BPF_MAP_TYPE_HASH ) ;
	__uint( max_entries , N_ROOTS           ) ;
	__uint( map_flags   , BPF_F_NO_PREALLOC ) ;
	__type( key         , EbpfHash          ) ;
	__type( value       , RootInfo          ) ;
} RootTab ;
static __always_inline EbpfHash _mk_hash(struct dentry* de) { return (EbpfHash){ 0 , (uint64_t)de } ; }
//
RootTab root_tab SEC(".maps") ;
struct {
	__uint ( type        , BPF_MAP_TYPE_ARRAY_OF_MAPS ) ;
	__uint ( max_entries , N_JOBS                     ) ;
	__type ( key         , uint32_t                   ) ;
	__array( values      , RootTab                    ) ;
} root_tabs SEC(".maps") ;

// for io_uring
typedef struct {
	uint8_t kind           ; // only used in io_ctxs1
	uint    flags          ; // .
	int     dfd            ;
	char    path[PATH_MAX] ;
} IoCtx ;
struct {
	__uint( type      , BPF_MAP_TYPE_TASK_STORAGE ) ;
	__uint( map_flags , BPF_F_NO_PREALLOC         ) ;
	__type( key       , int                       ) ;
	__type( value     , IoCtx                     ) ;
} io_ctxs1 SEC(".maps") ;
struct {
	__uint( type      , BPF_MAP_TYPE_TASK_STORAGE ) ;
	__uint( map_flags , BPF_F_NO_PREALLOC         ) ;
	__type( key       , int                       ) ;
	__type( value     , IoCtx                     ) ;
} io_ctxs2 SEC(".maps") ;

//
// utils
//

static __always_inline bool _is_valid_hash( EbpfHash h                ) { return h .val[0]            || h .val[1]            ; }
static __always_inline bool _is_eq_hash   ( EbpfHash h1 , EbpfHash h2 ) { return h1.val[0]==h2.val[0] && h1.val[1]==h2.val[1] ; }

static __always_inline bool _is_tracked_root_id  ( EbpfRootId rid                 ) { return rid>=EBPF_ROOT_ID_REPORT && rid< EBPF_ROOT_ID_EXT ; }
static __always_inline bool _is_ext_root_id      ( EbpfRootId rid                 ) { return rid>=EBPF_ROOT_ID_REPORT && rid>=EBPF_ROOT_ID_EXT ; }
static __always_inline bool _is_qualified_root_id( EbpfRootId rid , bool need_ext ) { // true if root_id is meaningful, whether emitted or not
	return rid>=EBPF_ROOT_ID_REPORT || ( !need_ext && rid==EBPF_ROOT_ID_LOST ) ;
}

static __always_inline void _fnv_add( EbpfHash* h , char v ) {
	h->val[0] = (h->val[0]^v) * 0x00000100000001b3 ;           // FNV-64 prime
	h->val[1] = (h->val[1]^v) * 0x00000100000001b3 ;           // .
}

static __always_inline void _fill_args( bool on_enter , bool is_32 , uint64_t/*out*/ args[8] , struct pt_regs* regs ) {
	#if defined(TARGET_ARCH_x86_64)
		if (is_32) {
			args[0] = BPF_CORE_READ(regs,bx) ;
			args[1] = BPF_CORE_READ(regs,cx) ;
			args[2] = BPF_CORE_READ(regs,dx) ;
			args[3] = BPF_CORE_READ(regs,si) ;
			args[4] = BPF_CORE_READ(regs,di) ;
			args[5] = BPF_CORE_READ(regs,bp) ;
		} else {
			args[0] = BPF_CORE_READ(regs,di ) ;
			args[1] = BPF_CORE_READ(regs,si ) ;
			args[2] = BPF_CORE_READ(regs,dx ) ;
			args[3] = BPF_CORE_READ(regs,r10) ;
			args[4] = BPF_CORE_READ(regs,r8 ) ;
			args[5] = BPF_CORE_READ(regs,r9 ) ;
		}
	#elif defined(TARGET_ARCH_aarch64)
		if (on_enter) args[0] = BPF_CORE_READ(regs,regs[0]) ;
		else          args[0] = BPF_CORE_READ(regs,orig_x0) ;
		/**/          args[1] = BPF_CORE_READ(regs,regs[1]) ;
		/**/          args[2] = BPF_CORE_READ(regs,regs[2]) ;
		/**/          args[3] = BPF_CORE_READ(regs,regs[3]) ;
		/**/          args[4] = BPF_CORE_READ(regs,regs[4]) ;
		/**/          args[5] = BPF_CORE_READ(regs,regs[5]) ;
	#elif defined(TARGET_ARCH_arm)
		#error to support 32-bit arm, args[0] must be saved in tv as it is no more in pt_regs at syscall exit time
		args[0] = BPF_CORE_READ(regs,uregs[0]) ;
		args[1] = BPF_CORE_READ(regs,uregs[1]) ;
		args[2] = BPF_CORE_READ(regs,uregs[2]) ;
		args[3] = BPF_CORE_READ(regs,uregs[3]) ;
		args[4] = BPF_CORE_READ(regs,uregs[4]) ;
		args[5] = BPF_CORE_READ(regs,uregs[5]) ;
	#elif defined(TARGET_ARCH_s390x) || defined(TARGET_ARCH_s390)
		if (on_enter) args[0] = BPF_CORE_READ(regs,gprs[2]  ) ;
		else          args[0] = BPF_CORE_READ(regs,orig_gpr2) ;
		/**/          args[1] = BPF_CORE_READ(regs,gprs[3]  ) ;
		/**/          args[2] = BPF_CORE_READ(regs,gprs[4]  ) ;
		/**/          args[3] = BPF_CORE_READ(regs,gprs[5]  ) ;
		/**/          args[4] = BPF_CORE_READ(regs,gprs[6]  ) ;
		/**/          args[5] = BPF_CORE_READ(regs,gprs[7]  ) ;
	#else
		#error "unsupported architecture"
	#endif
	if (is_32) {
		args[0] = (uint32_t)args[0] ;
		args[1] = (uint32_t)args[1] ;
		args[2] = (uint32_t)args[2] ;
		args[3] = (uint32_t)args[3] ;
		args[4] = (uint32_t)args[4] ;
		args[5] = (uint32_t)args[5] ;
	}
}

static __always_inline bool _is_32( struct task_struct* t , struct pt_regs* regs ) {
	#if defined(TARGET_ARCH_x86_64)
		return BPF_CORE_READ(t,thread_info.status) & 0x2 ;
	#elif defined(TARGET_ARCH_aarch64)
		return BPF_CORE_READ(regs,pstate) & 0x10 ;
	#elif !HAS_32
		return false ; // best effort : no detection if we dont know how to do it
	#else
		#error "unsupported architecture"
	#endif
}

static __always_inline uint64_t _get_arg1( bool is_32 , struct pt_regs* regs ) {
	uint64_t arg1 ;
	#if defined(TARGET_ARCH_x86_64)
		if (is_32) arg1 = BPF_CORE_READ(regs,cx) ;
		else       arg1 = BPF_CORE_READ(regs,si) ;
	#elif defined(TARGET_ARCH_aarch64)
		arg1 = BPF_CORE_READ(regs,regs[1]) ;
	#elif defined(TARGET_ARCH_arm)
		arg1 = BPF_CORE_READ(regs,uregs[1]) ;
	#elif defined(TARGET_ARCH_s390x) || defined(TARGET_ARCH_s390)
		arg1 = BPF_CORE_READ(regs,gprs[3]) ;
	#else
		#error "unsupported architecture"
	#endif
	if (is_32) arg1 = (uint32_t)arg1 ;
	return arg1 ;
}

#define HAS_FIELD(s,f) bpf_core_field_exists(((struct s*)0)->f)

static __always_inline bool _is_ok(long rc) {
	return (unsigned long)rc<(unsigned long)-4096 ; // negative values -4095 to -1 are error codes, -4096 is never used to denote a rc
}

static __always_inline bool _is_retry(long rc) {
	if ( rc==-EAGAIN                            ) return true  ;
	if ( rc==-EINTR                             ) return true  ;
	if ( -ERESTART_MAX<=rc && rc<=-ERESTART_MIN ) return true  ;
	/**/                                          return false ;
}

static __always_inline bool _is_dir(uint32_t mode) {
	return (mode&EBPF_S_IFMT)!=EBPF_S_IFDIR ;
}

static __always_inline bool _statx_is_read(uint mask) {
	return mask&(EBPF_STATX_TYPE|EBPF_STATX_MODE|EBPF_STATX_SIZE) ; // these are parts of inode that are part of file crc : link/reg, exe bit, size
}

static __always_inline bool _access_is_read(uint mode) {
	return mode&X_OK ;                                   // exe bit is part of file crc
}

static __always_inline EbpfScEntry _get_descr(EbpfEventHdr* hdr) {
	uint16_t nr = hdr->syscall&0x7fff ; if ( nr<0 || nr>=N_SYSCALLS ) return 0 ; // bad syscall
	#if HAS_32
		bool is_32 = hdr->syscall&0x8000 ;
	#else
		bool is_32 = false                  ;
	#endif
	return Syscalls[is_32][nr] ;
}

static __always_inline struct dentry* _dentry_from_fd( struct task_struct* t , int fd ) {
	if (fd==AT_FDCWD) return BPF_CORE_READ( t , fs,pwd.dentry ) ;
	if (fd<0        ) return 0                                  ;
	//
	struct fdtable* fdt = BPF_CORE_READ( t   , files,fdt ) ;
	uint            max = BPF_CORE_READ( fdt , max_fds   ) ;                                                    if ((uint)fd>=max) return 0 ; // fd is closed
	struct file*  * fda = BPF_CORE_READ( fdt , fd        ) ;
	struct file   * f   = 0                                ; bpf_probe_read_kernel( &f , sizeof(f) , fda+fd ) ; if (!f           ) return 0 ; // .
	//
	return BPF_CORE_READ( f , f_path.dentry ) ;
}

// state of current thread if its accesses must be captured, i.e. it belongs to a job and executes a tracked syscall or an io_uring operation
static __always_inline Task* _capturing1(struct task_struct* t) {
	Task* tv = bpf_task_storage_get( &tasks , t , 0/*value*/ , 0/*flags*/ ) ; if (!tv          ) return 0 ;
	/**/                                                                      if (tv->is_tracer) return 0 ;
	/**/                                                                      if (tv->disabled ) return 0 ;
	return tv ;
}
static __always_inline Task* _capturing2() {
	return _capturing1(bpf_get_current_task_btf()) ;
}

typedef struct {
	const char* dir    ;
	EbpfHash    hash   ;
	uint8_t     n_dots ;                                                                // number of . seen in current components (if 3, not empty, . or ..)
	bool        bad    ;
} RootHashCtx ;
static __noinline long/*stop*/ _root_hash_step( uint64_t idx , RootHashCtx* ctx ) {
	/**/                     if (idx>=PATH_MAX) return true/*stop*/ ;                   // please verifier
	char v = ctx->dir[idx] ;
	switch (v) {
		case 0   :
		case '/' : ctx->bad |= ctx->n_dots<=2 ; ctx->n_dots  = 0              ; break ; // dir must be canonic
		case '.' :                              ctx->n_dots += ctx->n_dots<=1 ; break ;
		default  :                              ctx->n_dots  = 3              ;
	}
	if (v) { _fnv_add( &ctx->hash , v ) ; return false/*stop*/ ; }
	else                                  return true /*.   */ ;
}
static __noinline EbpfHash _root_hash( const char* dir , EbpfHash init_h ) {
	if ( dir[0]!='/' && dir[0]!=0 ) goto Bad ;                                          // defensive : dir must be absolute (empty means </>)
	RootHashCtx ctx = {
		.dir    = dir
	,	.hash   = init_h
	,	.n_dots = 3
	} ;
	bpf_loop( PATH_MAX , _root_hash_step , &ctx , 0/*flags*/ ) ; if (ctx.bad) goto Bad ;
	/**/  return ctx.hash      ;
	Bad : return (EbpfHash){0} ;
}

static __always_inline pid_t _get_pid( struct task_struct *t , EbpfJobId job_id ) {
	struct pid* pid = BPF_CORE_READ( t , group_leader,thread_pid ) ;
	/**/                                                    if ( !pid                     ) return 0 ;
	uint32_t jid           = job_id                       ; if ( !jid || jid>=N_JOBS      ) return 0 ; // XXX/ : clang bug : use 32-bit
	uint     thread_ns_lvl = BPF_CORE_READ( pid , level ) ;
	uint     job_ns_lvl    = g_job_infos[jid].ns_lvl      ; if ( job_ns_lvl>thread_ns_lvl ) return 0 ;
	return BPF_CORE_READ( pid , numbers[job_ns_lvl].nr ) ;
}

//
// emission
//

static __always_inline bool _can_stop( struct task_struct* t , Task* tv , EbpfJobInfo* ji ) {
	if (tv->kernel                              ) return false ;                              // kernel threads (io_uring worker) cannot be stopped (best effort)
	if (ji->euid==0                             ) return true  ;                              // root can kill(SIGCONT) any process
	if (ji->euid!=BPF_CORE_READ(t,cred,euid.val)) return false ;                              // detect privilege changes as userland could not kill(SIGCONT)
	if (ji->egid!=BPF_CORE_READ(t,cred,egid.val)) return false ;                              // .
	/**/                                          return true  ;
}

// file info, as stat would report it
struct inode___v611 { __s64             i_mtime_sec ; uint32_t i_mtime_nsec ; } __attribute__((preserve_access_index)) ; // 6.11 <= linux
struct inode___v66  { struct timespec64 __i_mtime   ;                         } __attribute__((preserve_access_index)) ; // 6.6  <= linux < 6.11
struct inode___old  { struct timespec64 i_mtime     ;                         } __attribute__((preserve_access_index)) ; //         linux < 6.6
static __always_inline void _fill_ev_inode( Task* tv , bool tracked ) {
	struct dentry* de    = tv->access.dentry                ; if (!de   )                                        return ;
	EbpfEventHdr * hdr   = &tv->ev.hdr                      ;
	struct inode * inode = BPF_CORE_READ( de    , d_inode ) ; if (!inode) { hdr->file_kind = EBPF_FILE_NO_FILE ; return ; }
	umode_t        mode  = BPF_CORE_READ( inode , i_mode  ) ;
	//
	if (tracked) {
		if      ((mode&S_IFMT)==S_IFREG) hdr->file_kind = mode&S_IXALL ? EBPF_FILE_EXE : EBPF_FILE_REG ;
		else if ((mode&S_IFMT)==S_IFLNK) hdr->file_kind = EBPF_FILE_LNK                                ;
		else if ((mode&S_IFMT)==S_IFDIR) hdr->file_kind = EBPF_FILE_DIR                                ;
		else                             hdr->file_kind = EBPF_FILE_NO_FILE                            ;
		hdr->access.size = BPF_CORE_READ( inode , i_size ) ;
		#define MTIME_NS(in,sec,nsec) (uint64_t)BPF_CORE_READ(in,sec)*1000000000 + BPF_CORE_READ(in,nsec)
		if      (HAS_FIELD(inode___v611,i_mtime_sec     )) hdr->access.mtime_ns = MTIME_NS( (struct inode___v611*)inode , i_mtime_sec      , i_mtime_nsec      ) ;
		else if (HAS_FIELD(inode___v66 ,__i_mtime.tv_sec)) hdr->access.mtime_ns = MTIME_NS( (struct inode___v66 *)inode , __i_mtime.tv_sec , __i_mtime.tv_nsec ) ;
		else if (HAS_FIELD(inode___old ,i_mtime.tv_sec  )) hdr->access.mtime_ns = MTIME_NS( (struct inode___old *)inode , i_mtime.tv_sec   , i_mtime.tv_nsec   ) ;
		#undef MTIME_NS
	} else {
		if ((mode&S_IFMT)==S_IFDIR) hdr->file_kind = EBPF_FILE_DIR     ;
		else                        hdr->file_kind = EBPF_FILE_UNKNOWN ;
	}
}

static __always_inline bool/*proceed*/ _handle_err( EbpfEventHdr* hdr , int rc , bool expect_exist , bool need_ext ) {             // expect_exist is valid only if flgs&EBPF_F_DEP_STAT
	if (_is_ok(rc)) {
		hdr->flags |= EBPF_F_OK ;
		if ( (hdr->flags&EBPF_F_DEP_STAT) && hdr->file_kind==EBPF_FILE_UNKNOWN ) {
			if (expect_exist) hdr->file_kind = EBPF_FILE_EXIST   ;
			else              hdr->file_kind = EBPF_FILE_NO_FILE ;
		}
		return true/*proceed*/ ;
	}
	bool update_file = hdr->file_kind==EBPF_FILE_UNKNOWN && !need_ext ; // if 2-file, dont know which file error applies to
	bool no_file     = hdr->file_kind==EBPF_FILE_NO_FILE && !need_ext ; // .
	// some errors tell us info on file
	switch (rc) {
		case -ENOENT    : if (update_file) hdr->file_kind = EBPF_FILE_NO_FILE ; break ;
		case -EISDIR    : if (update_file) hdr->file_kind = EBPF_FILE_DIR     ; break ;
		case -EBUSY     :
		case -EEXIST    :
		case -ELIBBAD   :
		case -ENODATA   :
		case -ENOEXEC   :
		case -EOVERFLOW :
		case -ETXTBSY   :
			if      (update_file) hdr->file_kind = EBPF_FILE_EXIST   ;
			else if (no_file    ) hdr->file_kind = EBPF_FILE_UNKNOWN ;                                      // file was captured before file system could tell it exists, let userland stat it
		break ;
		case -EBADF        :
		case -E2BIG        :
		case -EFAULT       :
		case -EIO          :
		case -ELOOP        :
		case -EMFILE       :
		case -ENAMETOOLONG :
		case -ENOSPC       :
		case -ENFILE       :
		case -ENOMEM       :
		case -EOPNOTSUPP   : return false/*proceed*/ ;                                                         // these imply no file access
		default            : ;
	}
	return true/*proceed*/ ;
}

// push tv->ev to the ring buffer of its job, if the job is gone, the event is dropped
static __noinline bool/*ok*/ _emit( struct task_struct* t , Task* tv , int rc , bool expect_exist ) {                     // expect_exist is valid only if flgs&EBPF_F_DEP_STAT
	uint32_t      jid      = tv->job_id                               ; if ( !jid || jid>=N_JOBS   ) return false/*ok*/ ; // 32-bit to access ring_bufs
	EbpfJobInfo * ji       = g_job_infos + jid                        ;                                                   // XXX/ : clang bug : get ji before test on kind to please verifier
	Access      * access   = &tv->access                              ;
	EbpfEvent   * ev       = &tv->ev                                  ;
	EbpfEventHdr* hdr      = &ev->hdr                                 ;
	EbpfEventKind kind     = hdr->kind                                ; if ( !kind                 ) return true /*. */ ;
	uint32_t      sz       = sizeof(EbpfEventHdr) + tv->file_end      ; if ( sz>=sizeof(EbpfEvent) ) return false/*. */ ; // please verifier
	void*         rb       = bpf_map_lookup_elem( &ring_bufs , &jid ) ; if (  !rb                  ) return false/*. */ ;
	bool          stop     = false                                    ;
	bool          need_ext = kind==EBPF_DST || kind>=EBPF_2           ;                                                   // unless 2-file, only tracked files are reported
	bool          cancel   = false                                    ;
	//
	bool tracked =
		hdr->flags&EBPF_F_SEEN_LNK ? access->lnk_flags&LNK_LAST_TGT_TRACKED
		:                            _is_tracked_root_id(hdr->root_id)
	;
	if ( !tracked && !need_ext ) return true /*ok*/ ;
	//
	switch (kind) {
		case EBPF_READDIR   : if ( ji->magic_flags & EBPF_MAGIC_F_READDIR_OK ) return true /*ok*/ ; break ;
		case EBPF_EXEC_READ : hdr->kind = EBPF_READ ; kind = EBPF_NONE ;                            break ;
		case EBPF_EXEC      : cancel |= rc==0 ; stop |= rc!=0 ;                                     break ;               // if ok, all files are already reported else must walk interpreter chain
		default             : ;
	}
	_fill_ev_inode( tv , tracked ) ;
	if (kind>=EBPF_SYSCALL) {
		// filter out useless reports
		if ( !_handle_err( hdr , rc , expect_exist , need_ext ) ) return true/*stop*/ ;
		// manage timestamp
		if (HAS_STAMPS) hdr->access.stamp_ns = bpf_ktime_get_tai_ns() - TaiMinusRealNs ;                                  // reporting is done with CLOCK_REALTIME
	}
	// set stop when some actions may have to be carried out in userland
	switch (hdr->file_kind) {
		case EBPF_FILE_NO_FILE :                              break ;
		case EBPF_FILE_DIR     : stop |= need_ext           ; break ;                                                     // dir must be listed
		case EBPF_FILE_UNKNOWN :                                                                                          // file has to be stat'ed and dir may have to be listed
		case EBPF_FILE_EXIST   : stop  = true               ; break ;                                                     // file has to be stat'ed
		default                : stop |= access->is_overlay ; break ;                                                     // must probe each upper/lower for file existence
	}
	if (stop) stop &= _can_stop(t,tv,ji)         ;                                                                        // best effort if we cannot stop
	else      stop |= hdr->flags&EBPF_F_SEEN_LNK ;                                                                        // path reconstruction is not trivial
	if (kind>=EBPF_SYSCALL) {
		if (access->need_stop) {
			stop = true ;
		} else if (!stop) {
			int32_t room = RING_BUF_SZ - (int32_t)bpf_ringbuf_query(rb,BPF_RB_AVAIL_DATA) ;
			if (room<RING_BUF_MARGIN) stop = true ;                                                                       // force stop if ring buf has not enough room
		}
	} else {
		if (stop) {
			stop              = false ;
			access->need_stop = true  ;                                                                                   // stop at end of syscall
		}
	}
	if (cancel) {
		if (stop) hdr->kind = EBPF_NONE ;
		else      return true/*ok*/ ;
	}
	if (stop) {
		hdr->flags |= EBPF_F_STOP ;                                                                                       // tell userland to continue thread
		bpf_send_signal_thread(SIGSTOP) ;                                                                                 // and stop it
	}
	if ( bpf_ringbuf_output( rb , ev , sz&0x1fff , 0/*flags*/ )!=0 ) {                                                    // please verifier ; XXX/ : clang seems to have forgotten test on sz
		if (stop) bpf_send_signal_thread(SIGCONT) ;                                                                       // continue thread as userland has not been told to do so
		ji->overflow = true ;
		return false/*ok*/ ;
	}
	return true/*ok*/ ;
}

static __always_inline bool/*ok*/ _emit_simple( struct task_struct* t , Task* tv ) {                                // to use when rc/expect_exist is useless
	uint32_t     jid = tv->job_id                               ; if ( !jid || jid>=N_JOBS   ) return false/*ok*/ ; // 32-bit to access ring_bufs
	EbpfJobInfo* ji  = g_job_infos + jid                        ;                                                   // XXX/ : clang bug : get ji before test on kind to please verifier
	void*        rb  = bpf_map_lookup_elem( &ring_bufs , &jid ) ; if ( !rb                   ) return false/*. */ ;
	uint32_t     sz  = sizeof(EbpfEventHdr) + tv->file_end      ; if ( sz>=sizeof(EbpfEvent) ) return false/*. */ ; // please verifier
	//
	if ( bpf_ringbuf_output( rb , &tv->ev , sz , 0/*flags*/ )!=0 ) {
		ji->overflow = true ;
		return false/*ok*/ ;
	}
	return true/*ok*/ ;
}

static __always_inline void _panic( Task* tv , const char* reason ) {
	EbpfEvent* ev = &tv->ev ;
	int        n  ;
	ev->hdr.kind = EBPF_PANIC ;
	for( n=0 ; n<100 && reason[n] ; n++ ) ev->data[n] = reason[n] ; // 100 must be low enough for the verifier, but large enough to hold any error message
	tv->file_end = n ;
	_emit_simple( bpf_get_current_task_btf() , tv ) ;
}

static __always_inline bool/*ok*/ _emit_dst( struct task_struct* t , Task* tv , bool is_rename , uint flags , int rc ) {
	Access      * access = &tv->access ;
	EbpfEventHdr* hdr    = &tv->ev.hdr ;
	/**/                             hdr->kind   = EBPF_DST        ;
	if      (!is_rename            ) hdr->flags |= EBPF_F_DEP_STAT ;
	else if (flags&RENAME_EXCHANGE ) hdr->flags |= EBPF_F_DEP_ALL  ;
	else if (flags&RENAME_NOREPLACE) hdr->flags |= EBPF_F_DEP_STAT ;
	//
	if ( !_emit( t , tv , rc , false/*expect_exist*/ ) ) return false/*ok*/ ;
	//
	access->dst_reported = true ;
	access->dentry       = 0    ; // dst has been emitted, src must be fully analyzed
	return true/*ok*/ ;
}

//
// process tracking
//

// XXX/ : dont use SEC("tp/syscalls/xxx") : with some kernels (seen with ubuntu 7.0.0-44 with tp/syscalls/sys_enter_symlinkat), it only fires on cpu 0
// Such tracepoints go through perf, and for syscalls with user string args, perf_syscall_enter returns early if there is no perf event on current cpu, ignoring attached bpf programs
// and libbpf only opens its perf event on cpu 0

static __noinline void _do_magic( struct task_struct* t , bool is_32 , struct pt_regs* regs ) {
	uint64_t     args[8] = { 0 }                ; _fill_args( true/*on_enter*/ , is_32 , args , regs ) ;
	const char*  name    = (const char*)args[2] ;
	void*        value   = (void*      )args[0] ;
	EbpfMagicReq req     ;
	long         rc      = bpf_probe_read_user( &req , sizeof(EbpfMagicReq) , value ) ; if (rc!=0                    ) return ;
	/**/                                                                                if (req.magic!=EBPF_MAGIC_VAL) return ;      // avoid plain user code to trigger our magic by chance
	if (req.proc==EBPF_MAGIC_REGISTER) {
		uint32_t     jid = req.register_.job_id ; if ( !jid || jid>=N_JOBS ) return ;                                                // XXX/ : clang bug : use 32-bit
		EbpfJobInfo* ji  = g_job_infos + jid    ;                                                                                    // XXX/ : clang bug : get ji before test on tv to please verifier
		//
		if ( !_is_eq_hash( req.register_.cookie , ji->hash )) return ;                                                               // ensure access comes from process connected to daemon
		//
		Task        * tv  = bpf_task_storage_get( &tasks , t , 0/*value*/ , BPF_LOCAL_STORAGE_GET_F_CREATE ) ; if (!tv) return ;
		EbpfEventHdr* hdr = &tv->ev.hdr                                                                      ;
		//
		ji->dentry      = BPF_CORE_READ( t , fs , root.dentry ) ;
		ji->magic_flags = req.register_.magic_flags             ;
		ji->euid        = BPF_CORE_READ( t , cred,euid.val    ) ;                                                                    // record creds to detect privilege changes
		ji->egid        = BPF_CORE_READ( t , cred,egid.val    ) ;                                                                    // .
		ji->ns_lvl      = BPF_CORE_READ( t , thread_pid,level ) ;
		tv->job_id      = jid                                   ;
		tv->is_tracer   = true                                  ;                                                                    // jobs are registered by tracer
		hdr->key.job    = (uint32_t)BPF_CORE_READ(t,pid)        ;                                                                    // pid field is actually the tid
		hdr->key.thread = hdr->key.job                          ;
		return ;
	}
	Task* tv = bpf_task_storage_get( &tasks , t , 0/*value*/ , 0/*flags*/ ) ; if (!tv) return ;                                      // do not consider disabled to manipulate disabled
	switch (req.proc) {
		case EBPF_MAGIC_DISABLE : tv->disabled = true  ; break ;
		case EBPF_MAGIC_ENABLE  : tv->disabled = false ; break ;
		case EBPF_MAGIC_JOB     : {                                                                                                  // called once at start of tracee
			if (!tv->is_tracer) return ;                                                                                             // before this call, it used to be tracer
			uint32_t      jid = tv->job_id        ; if ( !jid || jid>=N_JOBS ) return ;                                              // XXX/ : clang bug : use 32-bit
			EbpfJobInfo * ji  = g_job_infos + jid ;
			EbpfEventHdr* hdr = &tv->ev.hdr       ;
			tv->is_tracer  = false               ;
			hdr->kind      = EBPF_JOB_START      ;
			hdr->start.pid = _get_pid( t , jid ) ;
			_emit_simple( t , tv ) ;
			if (ji->root_err) { _panic( tv , "cannot register root dirs" ) ; return ; }                                              // a tracer cannot emit, so report as soon as job has started
		} break ;
		case EBPF_MAGIC_ROOT : {
			if (!tv->is_tracer) return ;
			uint32_t     jid      = tv->job_id                                               ; if ( !jid || jid>=N_JOBS ) return   ; // 32-bit to access root_tabs
			EbpfJobInfo* ji       = g_job_infos + jid                                        ;                                       // XXX/ : clang bug : get ji before test on root_tab
			void       * root_tab = bpf_map_lookup_elem( &root_tabs , &jid )                 ; if ( !root_tab           ) return   ;
			bool         report   = _is_tracked_root_id(req.root.root_id)                    ;
			long         n1       = bpf_probe_read_user_str( tv->ev.data , PATH_MAX , name ) ; if ( n1<0                ) goto Bad ; // XXX/ : bpf_probe_read_user_str returns 0 for an empty input
			/**/                                                                               if ( n1==0               ) tv->ev.data[0] = 0 ; // ensure terminating null
			//
			RootInfo ri = {
				.dentry     = _dentry_from_fd( t , req.root.fd )
			,	.hash       = _root_hash( tv->ev.data , ji->hash/*init_h*/ )
			,	.root_id    = req.root.root_id
			,	.is_overlay = req.root.is_overlay
			} ;
			if (!_is_valid_hash(ri.hash)) goto Bad ;
			//
			ji->has_overlay |= ri.is_overlay ;
			//
			// register in root tab from both dentry and hash
			// in case of hash clash, be pessimistic (spurious deps instead of missing deps)
			EbpfHash key = _mk_hash(ri.dentry)                                                     ;
			long     rc  = bpf_map_update_elem( root_tab , &key     , &ri , report?0:BPF_NOEXIST ) ; if ( rc!=0 && rc!=-EEXIST ) goto Bad ;    // typically, table is full
			/**/     rc  = bpf_map_update_elem( root_tab , &ri.hash , &ri , report?0:BPF_NOEXIST ) ; if ( rc!=0 && rc!=-EEXIST ) goto Bad ;    // .
			break ;
		Bad :
			ji->root_err = true ;
		} break ;
		case EBPF_MAGIC_FINALIZE : {
			if (!tv->is_tracer) return ;
			uint32_t      jid = tv->job_id        ; if ( !jid || jid>=N_JOBS ) return ;                                                        // XXX/ : clang bug : use 32-bit
			EbpfJobInfo * ji  = g_job_infos + jid ;
			EbpfEventHdr* hdr = &tv->ev.hdr       ;
			ji->finalizing = true          ;                                                                                                   // prevent as much further activity as possible
			hdr->kind      = EBPF_OVERFLOW ;                                                                                                   // report if ring buf overflowed
			hdr->overflow  = ji->overflow  ;
			_emit_simple( t , tv ) ;
		}
		default : ;
	}
}

static __always_inline int _new_task( struct task_struct* ct , bool kernel ) {
	if ( kernel && !(BPF_CORE_READ(ct,flags)&IO_WORKER) ) return 0 ;
	//
	struct task_struct* pt  = bpf_get_current_task_btf()                                     ;
	Task              * ptv = bpf_task_storage_get( &tasks , pt , 0/*value*/ , 0/*flags*/  ) ; if ( !ptv                ) return 0 ;
	uint32_t            jid = ptv->job_id                                                    ; if ( !jid || jid>=N_JOBS ) return 0 ;
	EbpfJobInfo       * ji  = g_job_infos + jid                                              ;                                       // XXX/ : clang bug : get ji before test on ctv to please verifier
	//
	Task        * ctv  = bpf_task_storage_get( &tasks , ct , 0/*value*/ , BPF_LOCAL_STORAGE_GET_F_CREATE ) ; if (!ctv) { _panic(ptv,"cannot create thread entry") ; return 0 ; }
	EbpfEventHdr* chdr = &ctv->ev.hdr                                                                      ;
	//
	if (ctv->job_id) return 0 ;                                                                                                      // deduplicate
	ctv->job_id      = jid                             ;
	ctv->is_tracer   = ptv->is_tracer                  ;
	chdr->key.job    = ptv->ev.hdr.key.job             ;
	chdr->key.thread = (uint32_t)BPF_CORE_READ(ct,pid) ;                                                                             // pid field is actually the tid
	//
	if (ptv->is_tracer) return 0 ;
	//
	ctv->kernel = kernel ;
	//
	chdr->kind         = EBPF_THREAD_START    ;
	chdr->start.pid    = _get_pid( ct , jid ) ;
	chdr->start.kernel = kernel               ;
	_emit_simple( ct , ctv ) ;
	return 0 ;
}

// a new thread or process inherits the job of its creator
// sched_process_fork is called once creation is sure to succeed, so there will be a corresponding sched_process_exit
// 2 identical hooks are attached to fight recursion_misses (needed on 6.19+ for tp_btf hooks)
SEC("tp_btf/sched_process_fork") int BPF_PROG( on_fork1 , struct task_struct* parent , struct task_struct* child ) { return _new_task( child , false/*kernel*/ ) ; }
SEC("tp_btf/sched_process_fork") int BPF_PROG( on_fork2 , struct task_struct* parent , struct task_struct* child ) { return _new_task( child , false/*kernel*/ ) ; }

// io_uring workers are not created through fork, hence they are not seen above
// they are not announced as their creation may still fail (but their end is), they just need to belong to the job
// 2 identical hooks are attached to fight recursion_misses (needed on 6.19+ for tp_btf hooks)
SEC("tp_btf/task_newtask") int BPF_PROG( on_newtask1 , struct task_struct* child , uint64_t clone_flags ) { return _new_task( child , true/*kernel*/ ) ; }
SEC("tp_btf/task_newtask") int BPF_PROG( on_newtask2 , struct task_struct* child , uint64_t clone_flags ) { return _new_task( child , true/*kernel*/ ) ; }

// if a thread is killed while processing a syscall, its captures are never closed : nobody can depend on such accesses
// no need to duplicate as this is perf only
SEC("tp_btf/sched_process_exit")
int BPF_PROG( on_exit , struct task_struct* t ) {
	Task* tv = bpf_task_storage_get( &tasks , t , 0/*value*/ , 0/*flags*/ ) ; if ( !tv  || tv->is_tracer ) return 0 ;
	//
	tv->ev.hdr.kind = EBPF_THREAD_END ;
	_emit_simple( t , tv ) ;
	return 0 ;
}

//
// path resolution
//

typedef struct {
	Task       * tv        ;
	EbpfJobInfo* ji        ;
	void       * root_tab  ;
	RootInfo     root_info ;
	uint16_t     depth     ; // current entry is depth level under dentry
	uint8_t      n_dots    ; // number of . seen in current components (if 3, not empty, . or ..)
	bool         seen_lnk  ;
} LocateCtx ;

static __always_inline bool/*done*/ _locate_acquire( LocateCtx* ctx , EbpfHash h ) {
	RootInfo* ri = bpf_map_lookup_elem( ctx->root_tab , &h ) ; if (!ri) return false/*done*/ ;
	Task    * tv = ctx->tv                                   ;
	//
	ctx->root_info     = *ri         ;
	tv->ev.hdr.root_id = ri->root_id ;
	//
	return true/*done*/ ;
}

static long/*stop*/ _locate_step_hier( uint64_t idx , LocateCtx* ctx ) {
	Task         * tv  = ctx->tv               ;
	EbpfEventHdr * hdr = &tv->ev.hdr           ;
	struct dentry* de  = ctx->root_info.dentry ;
	//
	struct dentry* pde = BPF_CORE_READ( de , d_parent ) ;
	//
	if (pde==de) {
		ctx->root_info.is_overlay = false             ;
		hdr->root_id              = EBPF_ROOT_ID_LOST ;
		return true/*stop*/ ;
	}
	const char* name     = (const char*)BPF_CORE_READ( de , d_name.name )                        ;
	uint32_t    l1       =              BPF_CORE_READ( de , d_name.len  )+1/*null*/              ;
	uint32_t    file_end = tv->file_end                                                          ; if (file_end>PATH_MAX) return true ; // .
	long        n1       = bpf_probe_read_kernel_str( tv->ev.data+file_end , NAME_MAX+1 , name ) ; if (n1!=l1           ) return true ; // defensive
	if (file_end+l1>PATH_MAX) {                                                                                                         // name too long
		hdr->root_id = EBPF_ROOT_ID_NO_ACCESS ;
		return true/*stop*/ ;
	}
	tv->file_end = file_end + l1 ; // terminating null is a dir separator (converted to / in reverse order in userland)
	//
	ctx->root_info.dentry = pde ;
	return _locate_acquire( ctx , _mk_hash(pde) ) /*stop*/ ;
}

static __noinline long/*stop*/ _locate_step_file( uint64_t idx , LocateCtx* ctx ) {
	Task        * tv  = ctx->tv          ;
	EbpfEventHdr* hdr = &tv->ev.hdr      ; if (idx>=PATH_MAX) goto Unknown ;                                                      // please verifier
	char          v   = tv->ev.data[idx] ;
	switch (v) {
		case 0   :
		case '/' : {
			uint32_t nd = ctx->n_dots ; ctx->n_dots = 0 ;
			switch (nd) {
				case 0 :                                                                                                          // <>
				case 1 :                                                                                                          // <.>
					if (!v) {                                                                                                     // at end of name
						if ( idx > hdr->file_start+nd ) {
							uint32_t fe = idx - nd ;
							/**/      tv->file_end      = fe ;
							if (fe>0) tv->ev.data[fe-1] = 0  ;                                                                    // please verifier
							break ;
						}
					} else {
						if ( idx == hdr->file_start+nd ) goto MarkStart ;
					}
					hdr->flags &= ~EBPF_F_CANON ;
				break ;
				case 2 :                                                                                                          // <..>
					if (ctx->depth) {
						if (ctx->seen_lnk) goto Unknown ;                                                                         // we could have traversed a symlink since dentry
						ctx->depth-- ;
						hdr->flags &= ~EBPF_F_CANON ;
					} else {
						struct dentry* de  = ctx->root_info.dentry          ;
						struct dentry* pde = BPF_CORE_READ( de , d_parent ) ;
						EbpfJobInfo  * ji  = ctx->ji                        ;
						//
						if (pde==de) goto Unknown ;                                                                               // escaped from mount point
						_locate_acquire( ctx , _mk_hash(pde) ) ;
						ctx->root_info.dentry = pde ;
						goto MarkStart ;
					}
				break ;
				default : {
					uint32_t d = ctx->depth ;
					if ( d>=WALK_MAX_DEPTH-1                                                                   ) goto Unknown   ; // too deep
					if ( !d && _is_valid_hash(ctx->root_info.hash) && _locate_acquire(ctx,ctx->root_info.hash) ) goto MarkStart ;
					ctx->depth++ ;
				} break ;
			MarkStart :
				hdr->file_start  = idx + 1      ;
				hdr->flags      |= EBPF_F_CANON ;
			}
		} break ;
		case '.' : if (ctx->n_dots<=1) { ctx->n_dots++ ; break ; } [[fallthrough]] ;
		default :
			if ( !ctx->depth && _is_valid_hash(ctx->root_info.hash) ) {
				if (ctx->n_dots<3) {
					/**/                _fnv_add( &ctx->root_info.hash , '/' ) ;
					if (ctx->n_dots>=1) _fnv_add( &ctx->root_info.hash , '.' ) ;
					if (ctx->n_dots>=2) _fnv_add( &ctx->root_info.hash , '.' ) ;
				}
				_fnv_add( &ctx->root_info.hash , v ) ;
			}
			ctx->n_dots = 3 ;
	}
	return !v/*stop*/ ;
Unknown :
	hdr->flags   &= ~EBPF_F_CANON        ;                                                                                        // path is not analyzed until its end
	hdr->root_id  = EBPF_ROOT_ID_UNKNOWN ;
	return true/*stop*/ ;
}

static __noinline bool/*ok*/ _locate( Task* tv , struct dentry* dentry , uint16_t file_len , bool seen_lnk ) {
	EbpfEventHdr* hdr      = &tv->ev.hdr                              ;
	uint32_t      jid      = tv->job_id                               ; if ( !jid || jid>=N_JOBS ) goto Panic ; // 32-bit to access root_tabs
	EbpfJobInfo*  ji       = g_job_infos + jid                        ;                                         // XXX/ : clang bug : get ji before test on root_tab to please verifier
	void*         root_tab = bpf_map_lookup_elem( &root_tabs , &jid ) ; if ( !root_tab           ) goto Panic ;
	bool          is_abs   = file_len && tv->ev.data[0]=='/'          ;
	//
	LocateCtx ctx = {
		.tv       = tv
	,	.ji       = ji
	,	.root_tab = root_tab
	,	.seen_lnk = seen_lnk
	} ;
	*hdr             = (EbpfEventHdr){ .key=hdr->key , .syscall=hdr->syscall , .kind=hdr->kind } ;              // keep fields that are related to tv but are actually emitted
	hdr->flags       = 0                                                                         ;
	hdr->file_kind   = EBPF_FILE_UNKNOWN                                                         ;
	hdr->flags      |= EBPF_F_CANON                                                              ;
	hdr->file_start  = 0                                                                         ;
	tv ->file_end    = file_len                                                                  ;
	//
	// first, determine starting point
	hdr->root_id         = EBPF_ROOT_ID_NONE             ;
	ctx.root_info.dentry = is_abs ? ji->dentry : dentry  ;
	_locate_acquire(&ctx,_mk_hash(ctx.root_info.dentry)) ;
	// then walk through path
	if (file_len) bpf_loop( WALK_MAX_DEPTH , _locate_step_file , &ctx , 0/*flags*/ ) ;
	// post actions
	if (is_abs) {
		// abs paths can be rescued if analysis failed
		if (!_is_qualified_root_id(hdr->root_id,true/*need_ext*/)) {
			/**/                      hdr->root_id    = EBPF_ROOT_ID_ABS ;
			if (hdr->file_start!=1) { hdr->file_start = 1                ; hdr->flags &= ~EBPF_F_CANON ; }
		}
	} else {
		if (hdr->root_id==EBPF_ROOT_ID_NONE) bpf_loop( WALK_MAX_DEPTH , _locate_step_hier , &ctx , 0/*flags*/ ) ;
	}
	tv->access.is_overlay = ctx.root_info.is_overlay ;
	/**/                                     return true /*ok*/ ;
	Panic : _panic( tv , "cannot locate" ) ; return false/*. */ ;
}

//
// captures
//

static __noinline bool/*ok*/ _capture_solved( Task* tv , struct dentry* dentry ) {
	Access* access = &tv->access ;
	if (access->dentry                                             ) return true /*ok*/ ; // in case of overlay, merged is accessed, then phys, keep only merged
	if (!_locate( tv , dentry , 0/*file_len*/ , false/*seen_lnk*/ )) return false/*. */ ; // panic
	access->dentry = dentry ;
	return true/*ok*/ ;
}

// capture a path that could not be resolved : the path as provided by the user and the dir it is relative to
static __noinline bool/*ok*/ _capture_unsolved( struct task_struct* t , Task* tv , int dfd,const char* path , bool need_ext ) {
	Access      * access   = &tv->access                ;
	EbpfEvent   * ev       = &tv->ev                    ;
	EbpfEventHdr* hdr      = &ev->hdr                   ;
	long          n1       = 0                          ;                                                                   // includes terminating null
	bool          seen_lnk = access->lnk_flags&LNK_SEEN ;
	//
	if (access->dentry) {
		if (_is_qualified_root_id(hdr->root_id,need_ext)) return true/*ok*/ ;                                               // already correctly captured
		access->dentry = 0 ;                                                                                                // defensive, avoid leaving useless info
	}
	if (path) {
		if (access->in_io_uring) n1 = bpf_probe_read_kernel_str( ev->data , PATH_MAX , path ) ;                             // XXX/ : returns 0 for an empty path
		else                     n1 = bpf_probe_read_user_str  ( ev->data , PATH_MAX , path ) ;                             // .
		if (n1<0) {
			if ( access->in_io_uring || (hdr->flags&EBPF_F_OK) ) { _panic(tv,"cannot access path") ; return false/*ok*/ ; } // page is not resident any more, cannot do anything but report it
			hdr->root_id = EBPF_ROOT_ID_NO_ACCESS ;                                                                         // path was never accessible
			return true/*ok*/ ;
		}
	}
	if ( !hdr->file_kind  ) hdr->file_kind  = EBPF_FILE_UNKNOWN ;                                                           // keep best info
	/**/                    hdr->flags     &= ~EBPF_F_CANON     ;                                                           // in case file was captured, which may occur with 2-file accesses
	//
	struct dentry* dentry = 0 ; if ( !n1 || ev->data[0]!='/' ) dentry = _dentry_from_fd( t , dfd ) ;
	if ( !_locate( tv , dentry , n1/*file_len*/ , seen_lnk ) ) return false/*ok*/ ;                                         // panic
	if ( access->lnk_flags & LNK_SEEN                        ) hdr->flags |= EBPF_F_SEEN_LNK ;
	if ( _is_qualified_root_id(hdr->root_id,need_ext)        ) return true /*. */ ;                                         // correctly capture
	//
	// fall back to /proc/self
	long l1 = 0 ;
	if ( n1>=0 && n1<=PATH_MAX ) {                                                                                                                  // please verifier
		if (dfd==AT_FDCWD)                           l1 = bpf_snprintf( ev->data+n1 , NAME_MAX+1 , "/proc/self/cwd"   , 0/*data*/,0/*data_len*/ ) ;
		else               { uint64_t dfd_64 = dfd ; l1 = bpf_snprintf( ev->data+n1 , NAME_MAX+1 , "/proc/self/fd/%d" , &dfd_64  ,8/*.       */ ) ; }
	}
	if (l1<=0) { _panic(tv,"cannot call bpf_snprintf") ; return false/*ok*/ ; }
	hdr->file_start    = 0                             ;
	tv->file_end       = n1 + l1-1                     ;
	access->lnk_flags |= LNK_SEEN|LNK_LAST_TGT_TRACKED ;                                                                                            // be pessimistic
	hdr->root_id       = EBPF_ROOT_ID_ABS              ;
	return true/*ok*/ ;
}

// symlinks traversed during path resolution
// this is called for each traversed symlink, whether in rcu-walk or in ref-walk mode (a resolution may be restarted, in which case links are reported twice)
// the target is available from the inode for short links (those stored in the inode), else it is retrieved by the file system and consumer will have to read it
// note : vfs_get_link is not used by path resolution, which directly calls the file system
static __noinline int _do_follow_link( struct dentry* dentry , struct inode* inode , bool rcu ) {
	struct task_struct* t      = bpf_get_current_task_btf() ;
	Task              * tv     = _capturing1(t)             ; if (!tv) return 0 ;
	Access            * access = &tv->access                ;
	EbpfEvent         * ev     = &tv->ev                    ;
	EbpfEventHdr      * hdr    = &ev->hdr                   ;
	//
	if ( tv->dentry_path_res == dentry ) return 0 ;                                                                 // deduplicate, actually works as a one-entry cache
	/**/ tv->dentry_path_res =  dentry ;
	//
	// manage link
	//
	if (!_locate( tv , dentry , 0/*file_len*/ , false/*seen_lnk*/ )) return 0 ;                                     // panic
	hdr->kind          = EBPF_PATH_RES            ;
	hdr->flags        |= EBPF_F_DEP_LNK|EBPF_F_OK ;
	access->dentry  = dentry                   ;                                                                    // _fill_ev_inode needs it
	bool ok = _emit( t , tv , 0/*rc*/ , true/*expect_exist*/ ) ;
	access->dentry = 0 ;                                                                                            // dont leave incoherent info
	if (!ok) return 0 ;                                                                                             // panic
	//
	// manage target
	//
	const char*    target = BPF_CORE_READ( inode , i_link )                           ; if (!target) goto Unknown ;
	long           n1     = bpf_probe_read_kernel_str( ev->data , PATH_MAX , target ) ; if (n1<=0  ) goto Unknown ; // empty targets are forbidden
	struct dentry* pde    = ev->data[0]!='/' ? BPF_CORE_READ(dentry,d_parent) : 0 ;
	//
	if (!_locate( tv , pde/*dentry*/ , n1/*file_len*/ , true/*seen_lnk*/ )) return 0 ;                              // panic
	bool super_tracked = _is_tracked_root_id(hdr->root_id) || tv->file_end==hdr->file_start ;                       // we are tracked or a super-dir thereof
	//
	/**/               access->lnk_flags |= LNK_SEEN                                    ;
	if (super_tracked) access->lnk_flags |= LNK_SEEN_TGT_TRACKED | LNK_LAST_TGT_TRACKED ;                           // if a super-dir, resulting file may be tracked without ..
	else               access->lnk_flags &=                       ~LNK_LAST_TGT_TRACKED ;
	return 0 ;
Unknown :
	access->lnk_flags |= LNK_LAST_TGT_TRACKED | LNK_SEEN | LNK_SEEN_TGT_TRACKED ;                                   // we dont know where is target, be pessimistic
	return 0 ;
}
// 2 identical hooks are attached to fight recursion_misses
SEC("fentry/security_inode_follow_link") int BPF_PROG( on_follow_link1 , struct dentry* dentry , struct inode* inode , bool rcu ) { return _do_follow_link( dentry , inode , rcu ) ; }
SEC("fentry/security_inode_follow_link") int BPF_PROG( on_follow_link2 , struct dentry* dentry , struct inode* inode , bool rcu ) { return _do_follow_link( dentry , inode , rcu ) ; }

// all the syscalls that just resolve a path go through filename_lookup : stat, access, readlink, chmod, truncate, chdir, source of link, ...
// when it succeeds, path is the resolved object, and nothing has been modified yet
// no need to duplicate as this is perf only
SEC("fexit/filename_lookup")
int BPF_PROG( on_filename_lookup_entry , int dfd , struct filename* name , unsigned flags , struct path* path , struct path* root , int rc ) {
	/**/                                                     if (rc!=0                                ) return 0 ;                             // path is not set in that case
	Task         * tv     = _capturing2()                  ; if (!tv                                  ) return 0 ;
	EbpfScEntry    descr  = _get_descr(&tv->ev.hdr)        ; if (!descr                               ) return 0 ;
	/**/                                                     if (EBPF_SCE_KIND(descr)>=EBPF_SC_HAS_DST) return 0 ;                             // rename & link are processed in _do_nod2
	struct dentry* dentry = BPF_CORE_READ( path , dentry ) ; if (!dentry                              ) return 0 ;
	//
	_capture_solved( tv , dentry ) ;
	return 0 ;
}

// ensure open & co         are tracked before creation in case file is created
// ensure creation in upper are tracked                 in case of overlay
static __always_inline int _do_creat(struct dentry* dentry) {
	struct task_struct* t  = bpf_get_current_task_btf() ;
	Task              * tv = _capturing1(t)             ; if (!tv) return 0 ;
	//
	_capture_solved( tv , dentry ) ;   // first access is always right
	tv->ev.hdr.flags |= EBPF_F_CREAT ;
	return 0 ;
}
// no need to duplicate as this is perf only
SEC("fexit/security_inode_create" ) int BPF_PROG( on_inode_create  , struct inode* dir , struct dentry* dentry , umode_t mod       , int rc ) { return _do_creat(dentry) ; }
SEC("fexit/security_inode_copy_up") int BPF_PROG( on_inode_copy_up ,                     struct dentry* dentry , struct cred** new , int rc ) { return _do_creat(dentry) ; }

static __always_inline int _do_file_open( struct file* file , int rc ) {
	struct task_struct* t      = bpf_get_current_task_btf()        ;
	Task              * tv     = _capturing1(t)                    ; if (!tv                                  ) return 0 ;
	Access            * access = &tv->access                       ;
	EbpfEventHdr      * hdr    = &tv->ev.hdr                       ;
	EbpfScEntry         descr  = _get_descr(hdr)                   ; if (!descr                               ) return 0 ;
	/**/                                                             if (EBPF_SCE_KIND(descr)>=EBPF_SC_HAS_DST) return 0 ; // rename & link are processed in _do_nod2
	struct dentry     * dentry = BPF_CORE_READ(file,f_path.dentry) ; if (!dentry                              ) return 0 ;
	//
	if ( tv->dentry_open == dentry ) return 0 ;              // deduplicate, actually works as a one-entry cache
	/**/ tv->dentry_open =  dentry ;
	//
	_capture_solved( tv , dentry ) ;
	if (EBPF_SCE_KIND(descr)==EBPF_SC_EXEC) {                // exec may generate several opens, we have to report each of them
		hdr->kind   = EBPF_EXEC_READ ;                       // like EBPF_READ except for stop management (only send at en of syscall)
		hdr->flags |= EBPF_F_DEP_ALL ;
		_emit( t , tv , rc , true/*expect_exist*/ ) ;
		*access = (Access){ .need_stop=access->need_stop } ; // reset as exec may open several files (but preserve need_stop as we are not really a syscall)
	}
	return 0 ;
}
// 2 identical hooks are attached to fight recursion_misses
SEC("fexit/security_file_open") int BPF_PROG( on_file_open1 , struct file* file , int rc ) { return _do_file_open(file,rc) ; }
SEC("fexit/security_file_open") int BPF_PROG( on_file_open2 , struct file* file , int rc ) { return _do_file_open(file,rc) ; }

static __always_inline int _do_nod1(struct dentry* dentry) {
	/**/                        if (!dentry) return 0 ;
	Task * tv = _capturing2() ; if (!tv    ) return 0 ;
	_capture_solved( tv , dentry ) ;                                                        // first access is always right
	return 0 ;
}
static __always_inline int _do_nod2( struct dentry* old_dentry , struct dentry* new_dentry , bool is_rename , uint flags ) {
	struct task_struct* t      = bpf_get_current_task_btf() ;
	Task              * tv     = _capturing1(t)             ; if (!tv) return 0 ;
	Access            * access = &tv->access                ;
	//
	if (access->lnk_flags&LNK_SEEN_TGT_TRACKED) access->lnk_flags |= LNK_LAST_TGT_TRACKED ; // be pessimistic as we cant distinguish last link
	// dst
	if ( !new_dentry                                                     ) return 0 ;       // 2-file accesses must report both files in case one is a dir
	if ( !_capture_solved( tv , new_dentry )                             ) return 0 ;
	if ( !_is_qualified_root_id( tv->ev.hdr.root_id , true/*need_ext*/ ) ) return 0 ;       // root_id may be lost
	_emit_dst( t , tv , is_rename , flags , 0/*rc*/ ) ;
	if (!access->dst_reported) return 0 ;                                                   // capturing src is useless as we will process dst before src and erase done work
	// src
	if (!old_dentry) return 0 ;
	_capture_solved( tv , old_dentry ) ;
	return 0 ;
}
// no need to duplicate as this is perf only
SEC("fexit/security_path_mkdir"  ) int BPF_PROG( on_path_mkdir   , struct path* d ,struct dentry* e                                               ) { return _do_nod1(e            ) ; }
SEC("fexit/security_path_mknod"  ) int BPF_PROG( on_path_mknod   , struct path* d ,struct dentry* e                                               ) { return _do_nod1(e            ) ; }
SEC("fexit/security_path_rmdir"  ) int BPF_PROG( on_path_rmdir   , struct path* d ,struct dentry* e                                               ) { return _do_nod1(e            ) ; }
SEC("fexit/security_path_symlink") int BPF_PROG( on_path_symlink , struct path* d ,struct dentry* e                                               ) { return _do_nod1(e            ) ; }
SEC("fexit/security_path_unlink" ) int BPF_PROG( on_path_unlink  , struct path* d ,struct dentry* e                                               ) { return _do_nod1(e            ) ; }
SEC("fexit/security_path_link"   ) int BPF_PROG( on_path_link    ,                 struct dentry* oe , struct path* nd,struct dentry* ne          ) { return _do_nod2(oe,ne,false,0) ; }
SEC("fexit/security_path_rename" ) int BPF_PROG( on_path_rename  , struct path* od,struct dentry* oe , struct path* nd,struct dentry* ne , uint f ) { return _do_nod2(oe,ne,true ,f) ; }

//
// syscalls
//

static __always_inline bool/*expect_exist*/ _process_open_flags( EbpfEventHdr* hdr , int flags ) {
	hdr->kind = EBPF_READ ;
	if (_open_no_follow(flags)) hdr->flags |= EBPF_F_NO_FOLLOW ;
	if (_open_dir      (flags)) return false/*expect_exist*/ ;
	if (_open_do_write(flags)) {
		/**/                      hdr->kind   = EBPF_WRITE      ;
		if (_open_do_read(flags)) hdr->flags |= EBPF_F_DEP_REG  ;
		if (_open_do_stat(flags)) hdr->flags |= EBPF_F_DEP_STAT ;
	} else {
		hdr->flags |= EBPF_F_DEP_ALL ; // a fstat can be performed on returned fd
	}
	return !(flags&O_CREAT) ;
}

static __always_inline bool/*ok*/ _process_2_files( struct task_struct* t , Task* tv , bool is_rename , int dfd1,const char* path1 , int dfd2,const char* path2 , uint flags , int rc ) {
	EbpfEventHdr* hdr    = &tv->ev.hdr ;
	Access      * access = &tv->access ;
	//
	if (access->lnk_flags&LNK_SEEN_TGT_TRACKED) access->lnk_flags |= LNK_LAST_TGT_TRACKED ; // be pessimistic as we cant distinguish last link
	//
	// handle dst
	//
	if (!access->dst_reported) {
		if (!_capture_unsolved(t,tv,dfd2,path2,true/*need_ext*/)) return false/*ok*/ ;
		_emit_dst( t , tv , is_rename , flags , rc ) ;
	}
	//
	// handle src
	//
	if (!_capture_unsolved( t , tv , dfd1 , path1 , true/*need_ext*/ )) return false/*ok*/ ;
	if (is_rename) {
		if (flags&RENAME_EXCHANGE) hdr->kind = EBPF_EXCHANGE ;
		else                       hdr->kind = EBPF_RENAME   ;
	} else {
		/**/                         hdr->kind   = EBPF_LINK         ;
		if (flags&AT_SYMLINK_FOLLOW) hdr->flags &= ~EBPF_F_NO_FOLLOW ;
	}
	hdr->flags |= EBPF_F_DEP_ALL | EBPF_F_NO_FOLLOW ;
	return _emit( t , tv , rc , true/*expect_exchange*/ ) ;
}

static __always_inline uint64_t get_arg( uint64_t args[8] , int i , uint64_t dflt ) { // only 6 args are really necessary
	if (i==EBPF_SCE_NO_ARG) return dflt        ;                                      // XXX/ : buggy clang would not let go with an explicit bound check on i
	else                    return args[i&0x7] ;
}

// no need to duplicate as this hook is reliable
SEC("tp_btf/sys_enter")
int BPF_PROG( on_sys_enter , struct pt_regs* regs , long nr ) {
	struct task_struct* t = bpf_get_current_task_btf() ;
	#if defined(TARGET_ARCH_x86_64)
		nr &= ~X32_SYSCALL_BIT ;                 // x32 has no effect on data structures we are sensitive to
	#endif
	bool is_32 = _is_32( t , regs ) ;
	#if HAS_32
		bool is_32_no_panic = is_32 ;
	#else
		bool is_32_no_panic = false ;
	#endif
	//
	// when 32-bit is not supported, tracer and top-level processes are 64-bits, and other cases will panic
	if ( is_32_no_panic==is_32 && nr==NrSymlinkat[is_32_no_panic] && (int)_get_arg1(is_32_no_panic,regs)==EBPF_MAGIC_FD ) {
		_do_magic( t , is_32_no_panic , regs ) ;
		nr = -1 ;                                // dont process as an access
	}
	//
	Task        * tv  = _capturing1(t) ; if (!tv) return 0 ;
	EbpfEventHdr* hdr = &tv->ev.hdr    ;
	tv->access = (Access){0} ;
	if ( nr<0 || nr>=N_SYSCALLS ) hdr->syscall = 0x7fff ;
	else                          hdr->syscall = nr     ;
	if (is_32) {
		#if HAS_32
			hdr->syscall |= 0x8000 ;
		#else
			_panic( tv , "unsupported 32-bit process detected" ) ;
		#endif
	}
	return 0 ;
}

// no need to duplicate as this hook is reliable
SEC("tp_btf/sys_exit")
int BPF_PROG( on_sys_exit , struct pt_regs* regs , long rc ) {
	struct task_struct* t   = bpf_get_current_task_btf() ;
	Task              * tv  = _capturing1(t)             ; if ( !tv                 ) return 0 ;
	uint32_t            jid = tv->job_id                 ; if ( !jid || jid>=N_JOBS ) return 0 ;        // XXX/ : clang bug : use 32-bit
	EbpfJobInfo       * ji  = g_job_infos + jid          ;                                              // XXX/ : clang bug : get ji before test on desr to please verifier
	EbpfEventHdr      * hdr = &tv->ev.hdr                ;
	//
	if (ji->finalizing) {
		bpf_send_signal_thread(SIGKILL) ;
		return 0 ;
	}
	//
	EbpfScEntry descr     = _get_descr(hdr)                             ; if (!descr       ) return 0 ; // syscall accesses no file names
	/**/                                                                  if (_is_retry(rc)) return 0 ; // error is external, no real action
	uint8_t     sc_kind   = EBPF_SCE_KIND (descr)                       ;
	uint8_t     arg_dfd1  = EBPF_SCE_DFD1 (descr)                       ;
	uint8_t     arg_path1 = EBPF_SCE_PATH1(descr)                       ;
	uint8_t     arg_flgs  = EBPF_SCE_FLAGS(descr)                       ;
	uint64_t    args[8]   = { 0 }                                       ; _fill_args( false/*on_enter*/ , hdr->syscall&0x8000 , args , regs ) ; // keep 8 values to simplify indexing
	int         flags     = (int)get_arg( args , arg_flgs , 0/*dflt*/ ) ;
	//
	if (sc_kind>=EBPF_SC_HAS_DST) {
		uint8_t arg_dfd2  = EBPF_SCE_DFD2 (descr) ;
		uint8_t arg_path2 = EBPF_SCE_PATH2(descr) ;
		_process_2_files(
			t , tv
		,	sc_kind==EBPF_SC_RENAME
		,	(int)get_arg(args,arg_dfd1,AT_FDCWD) , (const char*)get_arg(args,arg_path1,0/*dflt*/)
		,	(int)get_arg(args,arg_dfd2,AT_FDCWD) , (const char*)get_arg(args,arg_path2,0/*.   */)
		,	flags
		,	rc
		) ;
	} else {
		bool ok = _capture_unsolved( t , tv , (int)get_arg(args,arg_dfd1,AT_FDCWD) , (const char*)get_arg(args,arg_path1,0/*dflt*/) , false/*need_ext*/ ) ; if (!ok) return 0 ;
		//
		uint8_t arg_mod      = EBPF_SCE_MOD (descr) ;
		uint8_t arg_mask     = EBPF_SCE_MASK(descr) ;
		uint8_t no_follow    = EBPF_SCE_NF  (descr) ;
		bool    expect_exist = true                 ;
		//
		switch (sc_kind) {
			case EBPF_SC_NONE      :                                                                                   return 0  ;
			case EBPF_SC_FORBIDDEN : if (!(ji->magic_flags&EBPF_MAGIC_F_FORBIDDEN_OK))_panic(tv,"forbidden syscall") ; return 0  ;
			case EBPF_SC_PATH      : hdr->kind = EBPF_READ    ;                                                        break     ; // ensure userland can depend on necessary symlinks to access file
			case EBPF_SC_READDIR   : hdr->kind = EBPF_READDIR ;                                                        goto Emit ;
			case EBPF_SC_READLINK  : hdr->kind = EBPF_READ    ; hdr->flags |= EBPF_F_DEP_LNK  ;                        break     ;
			case EBPF_SC_UPDATE    : hdr->kind = EBPF_WRITE   ; hdr->flags |= EBPF_F_DEP_STAT ;                        break     ;
			case EBPF_SC_EXEC      : hdr->kind = EBPF_EXEC    ;                                                        break     ; // if ok, all open files are already reported in on_file_open
			case EBPF_SC_CREAT     : expect_exist = _process_open_flags( hdr , O_CREAT|O_WRONLY|O_TRUNC ) ;            goto Emit ;
			case EBPF_SC_OPEN      : expect_exist = _process_open_flags( hdr , flags                    ) ;            goto Emit ;
			case EBPF_SC_OPEN2     : {
				int flags = BPF_CORE_READ( (struct open_how*)get_arg(args,arg_flgs,0/*dflt*/) , flags ) ;
				expect_exist = _process_open_flags( hdr , flags ) ;
			} goto Emit ;
			case EBPF_SC_STAT :
				/**/                                                          hdr->kind   = EBPF_READ       ;
				if      (!_statx_is_read (get_arg(args,arg_mask,-1/*dflt*/))) hdr->flags |= EBPF_F_DEP_STAT ;                      // if a mask is provided, it is a statx call
				else if (!_access_is_read(get_arg(args,arg_mod ,-1/*.   */))) hdr->flags |= EBPF_F_DEP_STAT ;                      // if a mod is provided, it is a access call
				else                                                          hdr->flags |= EBPF_F_DEP_ALL  ;                      // else, it is a stat call and size is accessible
			break ;
			case EBPF_SC_MKNOD :
				switch (get_arg(args,arg_mod,S_IFLNK)&S_IFMT) {                                                                    // if no arg_mod, it's a symlink
					case 0       :                                                                                                 // kernel interprets that as regular file
					case S_IFREG :
					case S_IFLNK : hdr->kind = EBPF_WRITE ; break ;
					default      : hdr->kind = EBPF_READ  ;                                                                        // no managed file is created
				}
				hdr->flags |= EBPF_F_DEP_STAT ;                                                                                    // sensitive to file existence (i.e. must not pre-exist)
			break ;
			case EBPF_SC_UNLINK :
				if ( flags & AT_REMOVEDIR )   hdr->kind = EBPF_READ   ;
				else                        { hdr->kind = EBPF_UNLINK ; hdr->flags |= EBPF_F_DEP_STAT ; }
			break ;
			default : _panic(tv,"bad syscall kind" ) ; return 0 ;                                                                  // defensive
		}
		switch (no_follow) {
			case EBPF_SC_MAY_NO_FOLLOW : no_follow = (flags&AT_SYMLINK_NOFOLLOW)!=0 ; break ;
			case EBPF_SC_MAY_FOLLOW    : no_follow = (flags&AT_SYMLINK_FOLLOW  )==0 ; break ;
			default : ;
		}
		if (no_follow) hdr->flags |= EBPF_F_NO_FOLLOW ;
		else           hdr->flags |= EBPF_F_DEP_LNK   ;
	Emit :
		_emit( t , tv , rc , expect_exist ) ;
	}
	return 0 ;
}

//
// io_uring : operations are executed either by the thread that submits them or by a worker, and their completion may be reported from yet another context
// so they are closed at the exit of their handler, which is the only place where we know to be in the context where captures were done
// args are laid out as for the equivalent syscall
//

static __always_inline Task* _capturing_io( struct task_struct* t , int rc , bool enter ) {
	Task  * tv     = _capturing1(t) ; if (!tv) return 0 ;
	Access* access = &tv->access    ;
	//
	if ( access->in_io_uring == 1+enter ) return 0  ; // deduplicate
	/**/ access->in_io_uring =  1+enter ;             // 0 reserved for not in io_io_uring
	if ( _is_retry(rc)                  ) return 0  ; // request will be re-issued (typically from a worker)
	else                                  return tv ;
}

// io contexts are created on demand as a request may be executed by any thread : a worker, the sq thread or the user thread that submits it
static __always_inline IoCtx* _io_ctx( struct task_struct* t , Task* tv , void* io_ctxs , bool enter ) {
	IoCtx* io_ctx = bpf_task_storage_get( io_ctxs , t , 0/*value*/ , enter?BPF_LOCAL_STORAGE_GET_F_CREATE:0 ) ; if (!io_ctx) { _panic(tv,"cannot create io context entry") ; return 0 ; }
	return io_ctx ;
}

// /!\ in recent kernels, filename is no longer available at fexit time, so we must record it at fentry time
// /!\ result is only available in cqe.res if handler has completed the request, else handler returns the error, in particular -EAGAIN if request is to be re-issued

struct delayed_filename___v70 {
	struct filename* __incomplete_filename ;
} __attribute__((preserve_access_index)) ;

#define MK_ACCESS( typ , sfx , field ) \
struct io_##typ##___old_##sfx { struct filename*              field ; } __attribute__((preserve_access_index)) ;                                                               \
struct io_##typ##___v70_##sfx { struct delayed_filename___v70 field ; } __attribute__((preserve_access_index)) ;                                                               \
static __always_inline const char* _io_get_path_##typ##_##sfx(struct io_##typ* req) {                                                                                          \
	if      (HAS_FIELD(io_##typ##___v70_##sfx,field.__incomplete_filename)) return BPF_CORE_READ( (struct io_##typ##___v70_##sfx*)req , field.__incomplete_filename , name ) ; \
	else if (HAS_FIELD(io_##typ##___old_##sfx,field                      )) return BPF_CORE_READ( (struct io_##typ##___old_##sfx*)req , field                       , name ) ; \
	else                                                                    return 0                                                                                         ; \
}

#define _IO_DO1( name , typ , file_field , kind_expr , active_flags_expr , inactive_flags_expr , dfd_expr , no_follow_expr , active_expr ) \
	MK_ACCESS( typ , name , file_field )                                                                                                                        \
	static __noinline int _do_io_##name##_entry(struct io_kiocb* req_) {                                                                                        \
		struct task_struct* t      = bpf_get_current_task_btf()                          ;                                                                      \
		Task              * tv     = _capturing_io( t ,      0/*rc*/   , true/*enter*/ ) ; if (!tv    ) return 0 ;                                              \
		IoCtx             * io_ctx = _io_ctx      ( t , tv , &io_ctxs1 , true/*.    */ ) ; if (!io_ctx) return 0 ;                                              \
		/**/                                                                                                                                                    \
		tv->access = (Access){0} ;                                                                                                                              \
		tv->ev.hdr.syscall = __NR_##name ;                                                                                                                      \
		/**/                                                                                                                                                    \
		struct io_##typ*    req            = (struct io_##typ*)(req_)                                    ;                                                      \
		bool                active         = (active_expr)                                               ;                                                      \
		/**/                io_ctx->flags  = active ? (active_flags_expr) : (inactive_flags_expr)        ;                                                      \
		if (no_follow_expr) io_ctx->flags |= EBPF_F_NO_FOLLOW                                            ;                                                      \
		/**/                io_ctx->kind   = active ? (kind_expr) : EBPF_READ                            ;                                                      \
		/**/                io_ctx->dfd    = (dfd_expr)                                                  ;                                                      \
		const char*         path           = _io_get_path_##typ##_##name(req)                            ;                                                      \
		int                 n1             = bpf_probe_read_kernel_str( io_ctx->path , PATH_MAX , path ) ; if (n1<=0) return 0 ;                                \
		return 0 ;                                                                                                                                              \
	}                                                                                                                                                           \
	/* 2 identical hooks are attached to fight recursion_misses */                                                                                              \
	SEC("fentry/io_"#name) int BPF_PROG( on_io_##name##_entry1 , struct io_kiocb* req_ ) { return _do_io_##name##_entry(req_) ; }                               \
	SEC("fentry/io_"#name) int BPF_PROG( on_io_##name##_entry2 , struct io_kiocb* req_ ) { return _do_io_##name##_entry(req_) ; }                               \
	static __noinline int _do_io_##name##_exit( struct io_kiocb* req_ , int rc ) {                                                                              \
		if (!rc) rc = req_->cqe.res ;                                                                                                                           \
		struct task_struct* t            = bpf_get_current_task_btf()                           ;                                                               \
		Task              * tv           = _capturing_io( t ,      rc        , false/*enter*/ ) ; if (!tv    ) return 0 ;                                       \
		IoCtx             * io_ctx       = _io_ctx      ( t , tv , &io_ctxs1 , false/*.    */ ) ; if (!io_ctx) return 0 ;                                       \
		EbpfEventHdr      * hdr          = &tv->ev.hdr                                          ;                                                               \
		bool                expect_exist ;                                                                                                                      \
		if (!_capture_unsolved( t , tv , io_ctx->dfd,io_ctx->path , false/*need_ext*/ )) return 0 ;                                                             \
		if (!io_ctx->kind) {                                                                           /* open like syscalls */                                 \
			expect_exist = _process_open_flags( hdr , io_ctx->flags ) ;                                                                                         \
		} else {                                                                                                                                                \
			expect_exist  = io_ctx->kind==EBPF_READ ;                                                                                                           \
			hdr->kind     = io_ctx->kind            ;                                                                                                           \
			hdr->flags   |= io_ctx->flags           ;                                                                                                           \
		}                                                                                                                                                       \
		_emit( t , tv , rc , expect_exist ) ;                                                                                                                   \
		return 0 ;                                                                                                                                              \
	}                                                                                                                                                           \
	/* 2 identical hooks are attached to fight recursion_misses */                                                                                              \
	SEC("fexit/io_"#name) int BPF_PROG( on_io_##name##_exit1 , struct io_kiocb* req_ , uint issue_flags , int ret ) { return _do_io_##name##_exit(req_,ret) ; } \
	SEC("fexit/io_"#name) int BPF_PROG( on_io_##name##_exit2 , struct io_kiocb* req_ , uint issue_flags , int ret ) { return _do_io_##name##_exit(req_,ret) ; }
#define IO_DO_AT1( name , typ , file_field , kind_expr , active_flags_expr , inactive_flags_expr ,                   dfd_field  , no_follow_expr , active_expr ) \
_IO_DO1          ( name , typ , file_field , kind_expr , active_flags_expr , inactive_flags_expr , BPF_CORE_READ(req,dfd_field) , no_follow_expr , active_expr )
#define IO_DO1(    name , typ , file_field , kind_expr , active_flags_expr , inactive_flags_expr ,                                no_follow_expr , active_expr ) \
_IO_DO1          ( name , typ , file_field , kind_expr , active_flags_expr , inactive_flags_expr , AT_FDCWD                     , no_follow_expr , active_expr )

#define IO_DO2( name , typ , is_rename ) \
	MK_ACCESS( typ , old_##name , oldpath )                                                                                                                     \
	MK_ACCESS( typ , new_##name , newpath )                                                                                                                     \
	static __noinline int _do_io_##name##_entry(struct io_kiocb* req_) {                                                                                        \
		struct task_struct* t       = bpf_get_current_task_btf()                          ;                                                                     \
		Task              * tv      = _capturing_io( t ,      0/*rc*/   , true/*enter*/ ) ; if (!tv     ) return 0 ;                                            \
		IoCtx             * io_ctx1 = _io_ctx      ( t , tv , &io_ctxs1 , true/*.    */ ) ; if (!io_ctx1) return 0 ;                                            \
		IoCtx             * io_ctx2 = _io_ctx      ( t , tv , &io_ctxs2 , true/*.    */ ) ; if (!io_ctx2) return 0 ;                                            \
		EbpfEventHdr      * hdr     = &tv->ev.hdr                                         ;                                                                     \
		/**/                                                                                                                                                    \
		tv->access = (Access){0} ;                                                                                                                              \
		hdr->syscall = __NR_##name ;                                                                                                                            \
		/**/                                                                                                                                                    \
		struct io_##typ* req            = (struct io_##typ*)(req_)                                      ;                                                       \
		/**/             io_ctx1->flags = BPF_CORE_READ(req,flags  )                                    ;                                                       \
		/**/             io_ctx1->dfd   = BPF_CORE_READ(req,old_dfd)                                    ;                                                       \
		/**/             io_ctx2->dfd   = BPF_CORE_READ(req,new_dfd)                                    ;                                                       \
		const char*      path1          = _io_get_path_##typ##_old_##name(req)                          ;                                                       \
		const char*      path2          = _io_get_path_##typ##_new_##name(req)                          ;                                                       \
		int              n1             = bpf_probe_read_kernel_str( io_ctx1->path , PATH_MAX , path1 ) ; if (n1<=0) return 0 ;                                 \
		/**/             n1             = bpf_probe_read_kernel_str( io_ctx2->path , PATH_MAX , path2 ) ; if (n1<=0) return 0 ;                                 \
		return 0 ;                                                                                                                                              \
	}                                                                                                                                                           \
	/* 2 identical hooks are attached to fight recursion_misses */                                                                                              \
	SEC("fentry/io_"#name) int BPF_PROG( on_io_##name##_entry1 , struct io_kiocb* req_ ) { return _do_io_##name##_entry(req_) ; }                               \
	SEC("fentry/io_"#name) int BPF_PROG( on_io_##name##_entry2 , struct io_kiocb* req_ ) { return _do_io_##name##_entry(req_) ; }                               \
	static __noinline int _do_io_##name##_exit( struct io_kiocb* req_ , int rc ) {                                                                              \
		if (!rc) rc = req_->cqe.res ;                                                                                                                           \
		struct task_struct* t       = bpf_get_current_task_btf()                           ;                                                                    \
		Task              * tv      = _capturing_io( t ,      rc        , false/*enter*/ ) ; if (!tv     ) return 0 ;                                           \
		IoCtx             * io_ctx1 = _io_ctx      ( t , tv , &io_ctxs1 , false/*.    */ ) ; if (!io_ctx1) return 0 ;                                           \
		IoCtx             * io_ctx2 = _io_ctx      ( t , tv , &io_ctxs2 , false/*.    */ ) ; if (!io_ctx2) return 0 ;                                           \
		_process_2_files(                                                                                                                                       \
			t , tv                                                                                                                                              \
		,	is_rename                                                                                                                                           \
		,	io_ctx1->dfd , io_ctx1->path                                                                                                                        \
		,	io_ctx2->dfd , io_ctx2->path                                                                                                                        \
		,	io_ctx1->flags                                                                                                                                      \
		,	rc                                                                                                                                                  \
		) ;                                                                                                                                                     \
		return 0 ;                                                                                                                                              \
	}                                                                                                                                                           \
	/* 2 identical hooks are attached to fight recursion_misses */                                                                                              \
	SEC("fexit/io_"#name) int BPF_PROG( on_io_##name##_exit1 , struct io_kiocb* req_ , uint issue_flags , int ret ) { return _do_io_##name##_exit(req_,ret) ; } \
	SEC("fexit/io_"#name) int BPF_PROG( on_io_##name##_exit2 , struct io_kiocb* req_ , uint issue_flags , int ret ) { return _do_io_##name##_exit(req_,ret) ; }

// io_openat calls io_openat2 on recent kernels (>=5.15), but deduplication makes this double call harmless
#define BCR(base,field)  BPF_CORE_READ(base,field)
	//         name         typ     file_field  kind_expr    active_flags_expr   inactive_flags_expr dfd_field  no_follow_expr                       active_expr
	IO_DO_AT1( openat     , open   , filename , 0           , BCR(req,how.flags) , 0                , dfd     , false                              , true                           )
	IO_DO_AT1( openat2    , open   , filename , 0           , BCR(req,how.flags) , 0                , dfd     , false                              , true                           )
	IO_DO_AT1( mkdirat    , mkdir  , filename , EBPF_READ   , 0                  , 0                , dfd     , true                               , true                           )
	IO_DO_AT1( statx      , statx  , filename , EBPF_READ   , EBPF_F_DEP_ALL     , EBPF_F_DEP_STAT  , dfd     , BCR(req,flags)&AT_SYMLINK_NOFOLLOW , _statx_is_read (BCR(req,mask)) )
	IO_DO_AT1( symlinkat  , link   , newpath  , EBPF_WRITE  , EBPF_F_DEP_STAT    , 0                , new_dfd , true                               , true                           )
	IO_DO_AT1( unlinkat   , unlink , filename , EBPF_UNLINK , EBPF_F_DEP_STAT    , 0                , dfd     , true                               , !(BCR(req,flags)&AT_REMOVEDIR) )
#if HAS_IO_URING_XATTR
	IO_DO1   ( getxattr   , xattr  , filename , EBPF_READ   , EBPF_F_DEP_STAT    , 0                ,           true                               , true                           )
	IO_DO1   ( setxattr   , xattr  , filename , EBPF_READ   , EBPF_F_DEP_STAT    , 0                ,           true                               , true                           )
#endif
//
//      name       typ    is_rename
IO_DO2( linkat   , link   , false )
IO_DO2( renameat , rename , true  )
#undef BCR
