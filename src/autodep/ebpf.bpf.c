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

#define N_JOBS  4096
#define N_ROOTS 4096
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
	LOC_NONE
,	LOC_UNKNOWN
,	LOC_DEP                           // repo root or a src dir
,	LOC_TMP
,	LOC_EXTERN
} Loc ;
typedef struct {                      // valid   |
	struct dentry* dentry           ; // access  | used to fight recursion_misses : fentry|fexit/* hooks may exceptionally miss a call, so critical hooks are duplicated and need deduplication
	bool           in_io_uring      ; // access  | .
	bool           is_tracer        ; // always  | true for tracer that launches job
	bool           kernel           ; // !tracer | true for threads executing io_uring reqs
	bool           disabled         ; // !tracer | autodep is disabled for this thread (not inherited)
	bool           need_stop        ; // access  |
	EbpfRootId     last_lnk_root_id ; // access  |
	bool           dst_reported     ; // access  | true if dest has already been reported
	bool           is_overlay       ; // access  |
	JobId          job_id           ; // always  |
	uint16_t       file_len         ; // !tracer | len of file name in ev
	EbpfEvent      ev               ; //         | event being built, off-stack as it is large
} Task ;
struct {                                              // state of the traced threads
	__uint( type      , BPF_MAP_TYPE_TASK_STORAGE ) ;
	__uint( map_flags , BPF_F_NO_PREALLOC         ) ;
	__type( key       , int                       ) ;
	__type( value     , Task                      ) ;
} tasks SEC(".maps") ;

typedef struct {
	uint64_t val1 ;                             // if ==1 : val is a dentry
	uint64_t val2 ;                             // dentry if val1==1, else val1/val2 is a 127-bit checksum on path
} RootKey ;
typedef struct {
	__uint( type        , BPF_MAP_TYPE_HASH ) ;
	__uint( max_entries , N_ROOTS           ) ;
	__uint( map_flags   , BPF_F_NO_PREALLOC ) ;
	__type( key         , RootKey           ) ;
	__type( value       , EbpfRootInfo      ) ; // value is either a RootId (if key.is_dentry) or a bool/*repo/src_dir vs super-dir*/ (if !key.is_dentry)
} RootTab ; //!                                                                val1        val2
static __always_inline RootKey _mk_key1( struct dentry* de ) { RootKey key = { 1         , (uint64_t)de   } ; return key ; }
static __always_inline RootKey _mk_key2( uint64_t h[2]     ) { RootKey key = { h[0]&~0x1 ,           h[1] } ; return key ; } // ensure no collision with dentry keys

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

static __always_inline void _fill_args( bool on_enter , bool is_32 , uint64_t args[6] , struct pt_regs* regs ) {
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

static __always_inline EbpfScEntry _get_descr(EbpfEvent* ev) {
	uint16_t nr = ev->hdr.syscall&0x7fff ; if ( nr<0 || nr>=N_SYSCALLS ) return 0 ; // bad syscall
	#if HAS_32
		bool is_32 = ev->hdr.syscall&0x8000 ;
	#else
		bool is_32 = false                  ;
	#endif
	return Syscalls[is_32][nr] ;
}

static __always_inline struct dentry* dentry_from_fd( struct task_struct* t , int fd ) {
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

static __always_inline void _handle_err( EbpfEvent* ev , int rc , bool expect_exist ) { // expect_exist is valid only if flgs&EBPF_F_DEP_STAT
	if (_is_ok(rc)) {
		ev->hdr.flags |= EBPF_F_OK ;
		if ( (ev->hdr.flags&EBPF_F_DEP_STAT) && ev->hdr.file_kind==EBPF_FILE_UNKNOWN ) {
			if (expect_exist) ev->hdr.file_kind = EBPF_FILE_EXIST   ;
			else              ev->hdr.file_kind = EBPF_FILE_NO_FILE ;
		}
		return ;
	}
	bool update_file = ev->hdr.file_kind==EBPF_FILE_UNKNOWN && ev->hdr.kind<EBPF_2 ;    // if 2-file, dont know to which file error applies
	bool no_file     = ev->hdr.file_kind==EBPF_FILE_NO_FILE && ev->hdr.kind<EBPF_2 ;    // .
	// some errors tell us info on file
	switch (rc) {
		case   -ENOENT       : if (update_file) ev->hdr.file_kind = EBPF_FILE_NO_FILE ; break ;
		case   -EISDIR       : if (update_file) ev->hdr.file_kind = EBPF_FILE_DIR     ; break ;
		case   -EBUSY        :
		case   -EEXIST       :
		case   -ELIBBAD      :
		case   -ENODATA      :
		case   -ENOEXEC      :
		case   -EOVERFLOW    :
		case   -ETXTBSY      :
			if      (update_file) ev->hdr.file_kind = EBPF_FILE_EXIST   ;
			else if (no_file    ) ev->hdr.file_kind = EBPF_FILE_UNKNOWN ;               // file was captured before file system could tell it exists, let userland stat it
		break ;
		case   -EBADF        :
		case   -E2BIG        :
		case   -EFAULT       :
		case   -EIO          :
		case   -ELOOP        :
		case   -EMFILE       :
		case   -ENAMETOOLONG :
		case   -ENOSPC       :
		case   -ENFILE       :
		case   -ENOMEM       :
		case   -EOPNOTSUPP   :
			ev->hdr.kind = EBPF_NOP ;                                                   // these imply no file access
		break ;
		default              : ;
	}
}

static __always_inline bool/*expect_exist*/ _process_open_flags( EbpfEvent* ev , int flags ) {
	ev->hdr.kind = EBPF_READ ;
	if (_open_no_follow(flags)) ev->hdr.flags |= EBPF_F_NO_FOLLOW ;
	if (_open_dir      (flags)) return false/*expect_exist*/ ;
	if (_open_do_write(flags)) {
		/**/                      ev->hdr.kind   = EBPF_WRITE      ;
		if (_open_do_read(flags)) ev->hdr.flags |= EBPF_F_DEP_REG  ;
		if (_open_do_stat(flags)) ev->hdr.flags |= EBPF_F_DEP_STAT ;
	} else {
		ev->hdr.flags |= EBPF_F_DEP_ALL ; // a fstat can be performed on returned fd
	}
	return !(flags&O_CREAT) ;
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
	const char* file       ;
	bool        seen_plain ;
	uint8_t     n_dots     ;                                                          // number of . seen in current components (max 3)
	uint16_t    n_dot_dots ;
} NDotDotsCtx ;
static long/*stop*/ _n_dot_dots_step( uint64_t idx , void* ctx ) {
	NDotDotsCtx* c = ctx          ;
	/**/                            if (idx>=PATH_MAX) idx = 0 ;                      // to please verifier
	char         v = c->file[idx] ;
	switch (v) {
		case 0   :
		case '/' :
			switch (c->n_dots) {
				case 0 :                                                              // empty : no update
				case 1 : break ;                                                      // .     : no update
				case 2 :                                                              // ..
					if (c->seen_plain) { c->n_dot_dots = -1 ; return true/*stop*/ ; } // .. after plain are too complex to track
					else                 c->n_dot_dots++ ;                            // initial ..
				break ;
				default : c->seen_plain = true ;
			}
			if (!v) return true/*stop*/ ;
			c->n_dots = 0 ;
		break ;
		case '.' :
			if (c->n_dots<=2) c->n_dots++ ;
		break ;
		default :
			c->n_dots = 3 ;                                                           // normal dir (i.e. neither . nor ..)
	}
	return false/*stop*/ ;
}
static __always_inline uint16_t _n_dot_dots(const char* file) {
	NDotDotsCtx ctx = { file } ;
	bpf_loop( PATH_MAX , _n_dot_dots_step , &ctx , 0/*flags*/ ) ;
	return ctx.n_dot_dots ;
}

typedef struct {
	const char* file       ;
	void*       root_tab   ;
	uint64_t    hash[2]    ;                                                    // hash provides a 127-bit crc, should be enough to ensure no collision, even with FNV
	uint8_t     n_dots     ;                                                    // number of . seen in current components (if 3, not empty, . or ..)
	EbpfRootId  root_id    ;
	bool        is_overlay ;
} LocateCtx ;
static __always_inline void _locate_fnv_add( LocateCtx* ctx , char v ) {
	{ uint64_t* hash = ctx->hash+0 ; *hash = (*hash^v) * 0x00000100000001b3 ; } // FNV-64 prime
	{ uint64_t* hash = ctx->hash+1 ; *hash = (*hash^v) * 0x00000100000001b3 ; } // .
}
static long/*stop*/ _locate_step( uint64_t idx , void* ctx ) {
	LocateCtx* c = ctx          ;
	/**/                          if (idx>=PATH_MAX) idx = 0 ;                  // to please verifier
	char       v = c->file[idx] ;
	switch (v) {
		case 0   :
		case '/' : {
			uint8_t n_dots = c->n_dots ;
			c->n_dots = 0 ;
			switch (n_dots) {
				case 0 :                                                        // empty : no update
				case 1 : return false/*stop*/ ;                                 // .     : no update
				case 2 :
					c->root_id = EBPF_ROOT_ID_UNKNOWN ;                         // .. is too complex to compute hash on canonic name
					c->hash[0] = 0                    ;
					c->hash[1] = 0                    ;
					return true /*stop*/ ;
				default : ;
			}
			if (c->root_tab) {
				RootKey       key = _mk_key2(c->hash)                         ;
				EbpfRootInfo* ri  = bpf_map_lookup_elem( c->root_tab , &key ) ;
				if (ri) {
					c->is_overlay = ri->is_overlay ;
					c->root_id    = ri->root_id    ;
					if (!ri->has_sub) return true/*stop*/ ;
				}
			}
			if (!v) return true/*stop*/ ;
			_locate_fnv_add( c , '/' ) ;
		} break ;
		case '.' :
			if (c->n_dots<=1) { c->n_dots++ ; return false/*stop*/ ; }
		[[fallthrough]] ;
		default :
			if (c->n_dots<3) {
				if (c->n_dots>=1) _locate_fnv_add( c , '.' ) ;
				if (c->n_dots>=2) _locate_fnv_add( c , '.' ) ;
			}
			_locate_fnv_add( c , v ) ;
			c->n_dots = 3 ;
	}
	return false/*stop*/ ;
}
static __always_inline EbpfRootId _locate(Task* tv) {
	uint32_t     jid      = tv->job_id                               ; if ( !jid || jid>=N_JOBS ) return EBPF_ROOT_ID_UNKNOWN ; // XXX/ : clang bug : use 32-bit
	EbpfJobInfo* ji       = g_job_infos + jid                        ;                                                          // XXX/ : clang bug : get ji before test on root_tab to please verifier
	void*        root_tab = bpf_map_lookup_elem( &root_tabs , &jid ) ; if ( !root_tab           ) return EBPF_ROOT_ID_UNKNOWN ;
	//
	LocateCtx ctx = {
		.file     = tv->ev.data
	,	.root_tab = root_tab
	,	.hash     = { ji->cookie[0] , ji->cookie[1] }                                                                           // use cookie as fnv hash seed
	,	.n_dots   = 3                                                                                                           // process initial /
	,	.root_id  = EBPF_ROOT_ID_EXTERN
	} ;
	bpf_loop( PATH_MAX , _locate_step , &ctx , 0/*flags*/ ) ;
	tv->is_overlay |= ctx.is_overlay ;
	return ctx.root_id ;
}
static __always_inline RootKey _root_key( const char* file , uint32_t job_id ) {
	uint32_t     jid  = job_id            ; if ( !jid || jid>=N_JOBS ) { RootKey e = {0} ; return e ; }                         // XXX/ : clang bug : use 32-bit
	EbpfJobInfo* ji   = g_job_infos + jid ;
	//
	LocateCtx ctx  = { .file=file , .root_tab=0 , .hash={ji->cookie[0],ji->cookie[1]} , .n_dots=3 } ;                           // n_dots=3 to process initial /
	bpf_loop( PATH_MAX , _locate_step , &ctx , 0/*flags*/ ) ;
	return _mk_key2(ctx.hash) ;
}

static __always_inline pid_t _get_ptid( struct task_struct *t , EbpfJobId job_id , bool get_pid ) {
	struct pid* pid ;
	if (get_pid) pid = BPF_CORE_READ( t , group_leader,thread_pid ) ;
	else         pid = BPF_CORE_READ( t ,              thread_pid ) ;
	/**/                                                    if ( !pid                     ) return 0 ;
	uint32_t jid           = job_id                       ; if ( !jid || jid>=N_JOBS      ) return 0 ; // XXX/ : clang bug : use 32-bit
	uint     thread_ns_lvl = BPF_CORE_READ( pid , level ) ;
	uint     job_ns_lvl    = g_job_infos[jid].ns_lvl      ; if ( job_ns_lvl>thread_ns_lvl ) return 0 ;
	return BPF_CORE_READ( pid , numbers[job_ns_lvl].nr ) ;
} //!                                                                                                       get_pid
static __always_inline pid_t _get_pid( struct task_struct *t , EbpfJobId jid ) { return _get_ptid( t , jid , true  ) ; }
static __always_inline pid_t _get_tid( struct task_struct *t , EbpfJobId jid ) { return _get_ptid( t , jid , false ) ; }

//
// emission
//

static __always_inline void _reset_ev( Task* tv , bool full ) {
	EbpfEvent* ev = &tv->ev ;
	//
	if (full) {                                                                                                    // reset syscall-wide infos
		tv->dentry           = 0                 ;
		tv->last_lnk_root_id = EBPF_ROOT_ID_NONE ;
		tv->need_stop        = false             ;
		tv->is_overlay       = false             ;
		tv->dst_reported     = false             ;
	}
	tv->file_len = 0                                                                                             ;
	ev->hdr      = (EbpfEventHdr){ .key=ev->hdr.key , .root_id=EBPF_ROOT_ID_UNKNOWN , .syscall=ev->hdr.syscall } ; // keep key and syscall
}

// push tv->ev to the ring buffer of its job, if the job is gone, the event is dropped
static __noinline bool/*ok*/ _emit( struct task_struct* t , Task* tv , int rc , bool expect_exist ) {                      // expect_exist is valid only if flgs&EBPF_F_DEP_STAT
	uint32_t      jid         = tv->job_id                               ; if ( !jid || jid>=N_JOBS ) return false/*. */ ; // 32-bit to access ring_bufs
	EbpfJobInfo*  ji          = g_job_infos + jid                        ;                                                 // XXX/ : clang bug : get ji before test on kind to please verifier
	EbpfEvent  *  ev          = &tv->ev                                  ;
	EbpfEventKind kind        = ev->hdr.kind                             ; if ( !kind               ) return true /*. */ ;
	uint32_t      sz          = sizeof(EbpfEventHdr)                     ;
	void*         rb          = bpf_map_lookup_elem( &ring_bufs , &jid ) ; if ( !rb                 ) return false/*. */ ;
	bool          syscall_end = kind>=EBPF_SYSCALL                       ;
	bool          stop        = false                                    ;
	if (kind>=EBPF_HAS_DATA) {
		// manage sz
		sz += tv->file_len ; if (sz>=sizeof(EbpfEvent)) return false/*ok*/ ;                                               // please verifier
		if (kind==EBPF_PANIC) goto Send ;
		if (kind>EBPF_NOP   ) {
			// filter out useless reports
			if      ( ev->hdr.root_id<EBPF_ROOT_ID_REPORT                             ) ev->hdr.kind = kind = EBPF_NOP ;
			else if ( kind==EBPF_READDIR && (ji->magic_flags&EBPF_MAGIC_F_READDIR_OK) ) ev->hdr.kind = kind = EBPF_NOP ;
			else {
				_handle_err( ev , rc , expect_exist ) ;
				// manage timestamp
				if (HAS_STAMPS) ev->hdr.access.stamp_ns = bpf_ktime_get_tai_ns() ;
			}
		}
		// manage stop
		if (kind!=EBPF_NOP) {
			if      ( ev->hdr.root_id==EBPF_ROOT_ID_ABS                    ) tv->is_overlay |= ji->is_overlay ;            // be pessimistic if we dont know where we are
			else if ( !(ev->hdr.flags&EBPF_F_CANON) && kind!=EBPF_PATH_RES ) tv->is_overlay |= ji->is_overlay ;            // also for unsolved path : root_id is that of its start dir
			if      ( ev->hdr.file_kind!=EBPF_FILE_NONE                    ) stop           |= tv->is_overlay ;            // must probe each upper/lower for file existence in userland
			if      ( kind==EBPF_EXEC && !(ev->hdr.flags&EBPF_F_OK)        ) stop            = true           ;            // must walk interpreter chain                    in userland
			if      ( kind>EBPF_NOP || kind==EBPF_DST )
				stop |=
					ev->hdr.file_kind==EBPF_FILE_UNKNOWN                                                                   // file has to be stat'ed
				||	ev->hdr.flags&EBPF_F_SEEN_LNK                                                                          // path reconstruction is not trivial
				||	ev->hdr.file_kind==EBPF_FILE_DIR && (kind>=EBPF_2||kind==EBPF_DST)                                     // a dir may have to or certainly must be listed
				;
		}
		if (stop) {
			if      (tv->kernel       )   stop = false ;                                                                   // io_uring worker threads cannot be stopped (best effort)
			else if (kind<EBPF_SYSCALL) { stop = false ; tv->need_stop = true ; }                                          // stop at end of syscall
		}
		if (kind>=EBPF_SYSCALL) {
			if (tv->need_stop) {
				stop = true ;
			} else if (!stop) {
				int room = RING_BUF_SZ - (int32_t)bpf_ringbuf_query( rb , BPF_RB_AVAIL_DATA ) ;
				if (room<RING_BUF_MARGIN) stop = true ;                                                                    // force stop if ring buf has not enough room
			}
		}
	}
Send :
	if ( kind!=EBPF_NOP || stop ) {
		if (stop) {
			if (kind==EBPF_NOP) ev->hdr.kind   = EBPF_NONE   ;
			/**/                ev->hdr.flags |= EBPF_F_STOP ;                                                             // tell userland to continue thread
			bpf_send_signal_thread(SIGSTOP) ;                                                                              // and stop it
		}
		if (bpf_ringbuf_output(rb,ev,sz,0/*flags*/)!=0) {
			if (stop) bpf_send_signal_thread(SIGCONT) ;                                                                    // continue thread as userland has not been told to do so
			ji->overflow = true ;
			return false/*ok*/ ;
		}
	}
	// cleanup
	_reset_ev( tv , kind>=EBPF_SYSCALL || kind==EBPF_PANIC || kind<=EBPF_THREAD_START ) ;
	return true/*ok*/ ;
}
static __always_inline bool/*ok*/ _emit_simple( struct task_struct* t , Task* tv ) {                                       // to use when rc/expect_exist is useless
	return _emit( t , tv , 0/*rc*/ , false/*expect_exist*/ ) ;
}

static __always_inline void _panic( Task* tv , const char* reason ) {
	EbpfEvent* ev = &tv->ev ;
	int        n  ;
	ev->hdr.kind = EBPF_PANIC ;
	for( n=0 ; n<256 && reason[n] ; n++ ) ev->data[n] = reason[n] ; // 256 must be low enough for the verifier, but large enough to hold any error message
	tv->file_len = n ;
	_emit_simple( bpf_get_current_task_btf() , tv ) ;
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
	/**/                                                                                if (req.magic!=EBPF_MAGIC_VAL) return ; // avoid plain user code to trigger our magic by chance
	if (req.proc==EBPF_MAGIC_REGISTER) {
		uint32_t     jid = req.register_.job_id ; if ( !jid || jid>=N_JOBS ) return ;                                           // XXX/ : clang bug : use 32-bit
		EbpfJobInfo* ji  = g_job_infos + jid    ;                                                                               // XXX/ : clang bug : get ji before test on tv to please verifier
		//
		if ( req.register_.cookie[0]!=ji->cookie[0] ) return ;                                                                  // ensure access comes from process connected to daemon
		if ( req.register_.cookie[1]!=ji->cookie[1] ) return ;                                                                  // .
		//
		Task      * tv  = bpf_task_storage_get( &tasks , t , 0/*value*/ , BPF_LOCAL_STORAGE_GET_F_CREATE ) ; if (!tv) return ;
		EbpfEvent * ev  = &tv->ev                                                                          ;
		struct pid* tid = BPF_CORE_READ( t , thread_pid )                                                  ; if (!tid) return ;
		//
		ji->ns_lvl         = BPF_CORE_READ( tid , level )   ;
		ji->magic_flags    = req.register_.magic_flags      ;
		tv->job_id         = jid                            ;
		tv->is_tracer      = true                           ;                                                                   // jobs are registered by tracer
		ev->hdr.key.job    = (uint32_t)BPF_CORE_READ(t,pid) ;                                                                   // pid field is actually the tid
		ev->hdr.key.thread = ev->hdr.key.job                ;
		return ;
	}
	Task* tv = bpf_task_storage_get( &tasks , t , 0/*value*/ , 0/*flags*/ ) ; if (!tv) return ;                                 // do not consider disabled to manipulate disabled
	switch (req.proc) {
		case EBPF_MAGIC_DISABLE : tv->disabled = true  ; break ;
		case EBPF_MAGIC_ENABLE  : tv->disabled = false ; break ;
		case EBPF_MAGIC_JOB     : {                                                                                             // called once at start of tracee
			if (!tv->is_tracer) return ;                                                                                        // before this call, it used to be tracer
			uint32_t     jid = tv->job_id        ; if ( !jid || jid>=N_JOBS ) return ;                                          // XXX/ : clang bug : use 32-bit
			EbpfJobInfo* ji  = g_job_infos + jid ;
			EbpfEvent  * ev  = &tv->ev           ;
			tv->is_tracer      = false               ;
			ev->hdr.kind       = EBPF_JOB_START      ;
			ev->hdr.start.pid  = _get_pid( t , jid ) ;
			ev->hdr.start.tid  = _get_tid( t , jid ) ;
			_emit_simple( t , tv ) ;
			if (ji->root_err) { _panic( tv , "cannot register root dirs" ) ; return ; }                                         // a tracer cannot emit, so report as soon as job has started
		} break ;
		case EBPF_MAGIC_ROOT : {
			if (!tv->is_tracer) return ;
			uint32_t     jid      = tv->job_id                                     ; if ( !jid || jid>=N_JOBS ) return ;        // 32-bit to access root_tabs
			EbpfJobInfo* ji       = g_job_infos + jid                              ;                                            // XXX/ : clang bug : get ji before test on root_tab to please verifier
			void       * root_tab = bpf_map_lookup_elem( &root_tabs , &jid )       ; if ( !root_tab           ) return ;
			bool         is_plain = req.root.root_info.root_id>=EBPF_ROOT_ID_PLAIN ;
			//
			ji->is_overlay |= req.root.root_info.is_overlay ; // maintain max of is_overlay fields to be pessimistic in cases where we dont know where we are
			//
			{	// register in dentry based map
				struct dentry* dentry = dentry_from_fd( t , req.root.fd )                                          ; if ( !dentry              ) goto RootErr ;
				RootKey        key    = _mk_key1(dentry)                                                           ;
				long           rc     = bpf_map_update_elem( root_tab , &key , &req.root.root_info , BPF_NOEXIST ) ; if ( rc!=0 && rc!=-EEXIST ) goto RootErr ; // typically, table is full
			}
			{	// register in path based map
				// XXX/ : bpf_probe_read_user_str returns 0 for an empty input
				long    n1  = bpf_probe_read_user_str( tv->ev.data , PATH_MAX , name ) ; if (n1<0                ) goto RootErr ;
				RootKey key = _root_key( tv->ev.data , jid )                           ; if (!key.val1&&!key.val2) goto RootErr ;                               // root dir must be canonic
				//
				// in case of hash clash, be pessimistic (spurious deps instead of missing deps)
				long rc = bpf_map_update_elem( root_tab , &key , &req.root.root_info , is_plain?0:BPF_NOEXIST ) ; if ( rc!=0 && rc!=-EEXIST ) goto RootErr ;    // typically, table is full
			}
			break ;
		RootErr :
			ji->root_err = true ;
		} break ;
		case EBPF_MAGIC_FINALIZE : {
			if (!tv->is_tracer) return ;
			uint32_t     jid = tv->job_id        ; if ( !jid || jid>=N_JOBS ) return ; // XXX/ : clang bug : use 32-bit
			EbpfJobInfo* ji  = g_job_infos + jid ;
			EbpfEvent  * ev  = &tv->ev           ;
			ji->finalizing   = true          ;                                         // prevent as much further activity as possible
			ev->hdr.kind     = EBPF_OVERFLOW ;                                         // report if ring buf overflowed
			ev->hdr.overflow = ji->overflow  ;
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
	Task     * ctv = bpf_task_storage_get( &tasks , ct , 0/*value*/ , BPF_LOCAL_STORAGE_GET_F_CREATE ) ; if (!ctv) { _panic(ptv,"cannot create thread entry") ; return 0 ; }
	EbpfEvent* cev = &ctv->ev                                                                          ;
	//
	if (ctv->job_id) return 0 ;                                                                                                      // deduplication
	ctv->job_id         = jid                             ;
	ctv->is_tracer      = ptv->is_tracer                  ;
	cev->hdr.key.job    = ptv->ev.hdr.key.job             ;
	cev->hdr.key.thread = (uint32_t)BPF_CORE_READ(ct,pid) ;                                                                          // pid field is actually the tid
	//
	if (ptv->is_tracer) return 0 ;
	//
	ctv->kernel = kernel ;
	//
	if (kernel) { //!                                         value
		IoCtx* io_ctx1 = bpf_task_storage_get( &io_ctxs1 , ct , 0 , BPF_LOCAL_STORAGE_GET_F_CREATE ) ; if (!io_ctx1) { _panic(ctv,"cannot create io context entry 1") ; return 0 ; }
		IoCtx* io_ctx2 = bpf_task_storage_get( &io_ctxs2 , ct , 0 , BPF_LOCAL_STORAGE_GET_F_CREATE ) ; if (!io_ctx2) { _panic(ctv,"cannot create io context entry 2") ; return 0 ; }
	}
	//
	cev->hdr.kind         = EBPF_THREAD_START    ;
	cev->hdr.start.pid    = _get_pid( ct , jid ) ;
	cev->hdr.start.tid    = _get_tid( ct , jid ) ;
	cev->hdr.start.kernel = kernel               ;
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

#define WALK_MAX_DEPTH 256 // the kernel puts no limit on depth, paths deeper than that make the job untrustable
typedef struct {
	void*          root_tab     ;
	struct dentry* dentry       ;
	Task         * tv           ;
	int16_t        n_components ;
	uint16_t       off          ;
	bool           ok           ;
} WalkCtx ;
static long/*stop*/ _walk_step( uint64_t idx , void* ctx ) { //!                             stop
	WalkCtx      * c        = ctx                                    ; if (!c       ) return true ;                                                                          // to please verifier
	Task         * tv       = c->tv                                  ; if (!tv      ) return true ;                                                                          // .
	EbpfEvent    * ev       = &tv->ev                                ;
	struct dentry* dentry   = c->dentry                              ; if (!dentry  ) return true ;                                                                          // .
	void         * root_tab = c->root_tab                            ; if (!root_tab) return true ;                                                                          // .
	RootKey        key      = _mk_key1(dentry)                       ;
	EbpfRootInfo * ri       = bpf_map_lookup_elem( root_tab , &key ) ;
	if (ri) {
		ev->hdr.root_id  = ri->root_id    ;
		tv->is_overlay  |= ri->is_overlay ;
		return true ;
	}
	struct dentry* parent = BPF_CORE_READ( dentry , d_parent )                            ; if (parent==dentry   ) { ev->hdr.root_id = EBPF_ROOT_ID_EXTERN ; return true ; } // unknown mount root
	uint32_t       off    = c->off                                                        ; if (off     >PATH_MAX)                                           return true ;   // to please verifier
	const char*    name   = (const char*)BPF_CORE_READ( dentry , d_name.name )            ;
	uint32_t       len1   =              BPF_CORE_READ( dentry , d_name.len  )+1/*null*/  ; if (off+len1>PATH_MAX) { ev->hdr.root_id = EBPF_ROOT_ID_EXTERN ; return true ; } // path too long
	long           n1     = bpf_probe_read_kernel_str( ev->data+off , NAME_MAX+1 , name ) ; if (n1!=len1         )                                           return true ;   // defensive
	//
	c->n_components++ ;
	c->off    = off + (uint32_t)n1 ; // terminating null acts as a component separator and will be converted into / (in reverse order) in userland
	c->dentry = parent             ;
	return false/*stop*/ ;
}
static __always_inline int16_t/*n_components*/ _walk( Task* tv , struct dentry* dentry ) {
	EbpfEvent* ev       = &tv->ev                                  ;
	uint32_t   jid      = tv->job_id                               ;                            // 32-bit to access root_tabs
	void*      root_tab = bpf_map_lookup_elem( &root_tabs , &jid ) ; if (!root_tab) return -1 ;
	ev->hdr.root_id = EBPF_ROOT_ID_UNKNOWN ;
	WalkCtx ctx = {
		.root_tab     = root_tab
	,	.dentry       = dentry
	,	.tv           = tv
	,	.n_components = 0
	,	.off          = tv->file_len                                                            // append to whatever is already there
	} ;
	bpf_loop( WALK_MAX_DEPTH , _walk_step , &ctx , 0/*flags*/ ) ;
	if (ev->hdr.root_id==EBPF_ROOT_ID_UNKNOWN) { _panic(tv,"cannot walk") ; return -1/*n_components*/ ; }
	tv->file_len = ctx.off ;
	return ctx.n_components ;
}

// file info, as stat would report it
struct inode___v611 { __s64             i_mtime_sec ; uint32_t i_mtime_nsec ; } __attribute__((preserve_access_index)) ; // 6.11 <= linux
struct inode___v66  { struct timespec64 __i_mtime   ;                         } __attribute__((preserve_access_index)) ; // 6.6  <= linux < 6.11
struct inode___old  { struct timespec64 i_mtime     ;                         } __attribute__((preserve_access_index)) ; //         linux < 6.6
static __always_inline void _fill_ev_inode( EbpfEvent* ev , struct dentry* dentry , bool full ) {
	struct inode* inode = BPF_CORE_READ( dentry , d_inode ) ; if (!inode) { ev->hdr.file_kind = EBPF_FILE_NO_FILE ; return ; }
	umode_t       mode  = BPF_CORE_READ( inode  , i_mode  ) ;
	//
	if (full) {
		if      ((mode&S_IFMT)==S_IFREG) ev->hdr.file_kind = mode&S_IXALL ? EBPF_FILE_EXE : EBPF_FILE_REG ;
		else if ((mode&S_IFMT)==S_IFLNK) ev->hdr.file_kind = EBPF_FILE_LNK                                ;
		else if ((mode&S_IFMT)==S_IFDIR) ev->hdr.file_kind = EBPF_FILE_DIR                                ;
		else                             ev->hdr.file_kind = EBPF_FILE_NO_FILE                            ;
		ev->hdr.access.size = BPF_CORE_READ( inode , i_size ) ;
		#define MTIME_NS(in,sec,nsec) (uint64_t)BPF_CORE_READ(in,sec)*1000000000 + BPF_CORE_READ(in,nsec)
		if      (HAS_FIELD(inode___v611,i_mtime_sec     )) ev->hdr.access.mtime_ns = MTIME_NS( (struct inode___v611*)inode , i_mtime_sec      , i_mtime_nsec      ) ;
		else if (HAS_FIELD(inode___v66 ,__i_mtime.tv_sec)) ev->hdr.access.mtime_ns = MTIME_NS( (struct inode___v66 *)inode , __i_mtime.tv_sec , __i_mtime.tv_nsec ) ;
		else if (HAS_FIELD(inode___old ,i_mtime.tv_sec  )) ev->hdr.access.mtime_ns = MTIME_NS( (struct inode___old *)inode , i_mtime.tv_sec   , i_mtime.tv_nsec   ) ;
		#undef MTIME_NS
	} else {
		if ((mode&S_IFMT)==S_IFDIR) ev->hdr.file_kind = EBPF_FILE_DIR     ;
		else                        ev->hdr.file_kind = EBPF_FILE_UNKNOWN ;
	}
	ev->hdr.flags |= EBPF_F_CANON ;
}

//
// captures
//

static __noinline bool/*ok*/ _capture_solved( Task* tv , struct dentry* dentry ) {
	EbpfEvent* ev           = &tv->ev              ; if (ev->hdr.file_kind) return true /*ok*/ ; // already solved
	int16_t    n_components = _walk( tv , dentry ) ; if (n_components<0   ) return false/*. */ ; // panic
	//
	_fill_ev_inode( ev , dentry , ev->hdr.root_id>=EBPF_ROOT_ID_PLAIN ) ;
	return true/*ok*/ ;
}

// capture a path that could not be resolved : the path as provided by the user and the dir it is relative to
static __noinline bool/*ok*/ _capture_unsolved( struct task_struct* t , Task* tv , int dfd,const char* path , bool need_extern ) {
	EbpfEvent* ev      = &tv->ev                                 ;
	bool       no_lnks = tv->last_lnk_root_id==EBPF_ROOT_ID_NONE ;
	long       n1      = 0                                       ;                                                                  // includes terminating null
	uint16_t   ndd     = 0                                       ;
	//
	if (ev->hdr.file_kind) {                                                                                                        // file is already known
		if (ev->hdr.root_id>=EBPF_ROOT_ID_REPORT) return true/*ok*/ ;                                                               // path has been fully built
		if (!need_extern                        ) return true/*. */ ;                                                               // external paths (not fully built) are not needed
	}
	//
	if (path) {
		if (tv->in_io_uring) n1 = bpf_probe_read_kernel_str( ev->data , PATH_MAX , path ) ;                                         // XXX/ : returns 0 for an empty path
		else                 n1 = bpf_probe_read_user_str  ( ev->data , PATH_MAX , path ) ;                                         // .
		if (n1<=0) {
			if (n1==0) {
				if (!need_extern) goto NoAccess ;                                                                                   // empty path
			} else {
				if ( tv->in_io_uring || (ev->hdr.flags&EBPF_F_OK) ) { _panic(tv,"cannot access path") ; return false/*ok*/ ; }      // page is not resident any more, cannot do anything but report it
				goto NoAccess ;                                                                                                     // path was never accessible
			}
		}
		ndd = _n_dot_dots(ev->data) ;
	}
	if (!ev->hdr.file_kind) ev->hdr.file_kind  = EBPF_FILE_UNKNOWN ;                                                                // keep best info
	/**/                    ev->hdr.flags     &= ~EBPF_F_CANON     ;                                                                // in case file was captured, which may occur with 2-file accesses
	//
	if ( !no_lnks                                                                       ) ev->hdr.flags |= EBPF_F_SEEN_LNK ;
	if ( !need_extern && tv->last_lnk_root_id==EBPF_ROOT_ID_EXTERN && ndd!=(uint16_t)-1 ) goto Extern ;
	if ( n1>0 && ev->data[0]=='/' ) {                                                                                               // absolute path, no dfd interpretation
		EbpfRootId ri = _locate(tv) ;
		if ( !need_extern && no_lnks && (ri==EBPF_ROOT_ID_EXTERN||ri==EBPF_ROOT_ID_SUPER) ) goto Extern ;
		ev->hdr.root_id = EBPF_ROOT_ID_ABS ;
		tv->file_len    = (uint16_t)n1-1   ;                                                                                        // exclude terminating null
		return true/*ok*/ ;
	}
	// relative path, interpret dfd
	tv->file_len = (uint16_t)n1 ;                                                                                                   // prepare walk after relative path
	struct dentry* dentry       = dentry_from_fd( t , dfd ) ; if (!dentry       ) goto NoAccess      ;                              // if dfd is closed : no access
	int16_t        n_components = _walk( tv , dentry )      ; if (n_components<0) return false/*ok*/ ;
	switch (ev->hdr.root_id) {
		case EBPF_ROOT_ID_EXTERN : if ( !need_extern && no_lnks && ndd<=(uint16_t)n_components ) goto Extern ; else break ;         // if we did not escape from extern root
		case EBPF_ROOT_ID_SUPER  : if ( !need_extern && no_lnks && ndd< (uint16_t)n_components ) goto Extern ; else break ;         // if we do not actually reach super-dir
		default                  : if (                            ndd<=(uint16_t)n_components ) return true ; else break ;         // we know where we are, path is correct unless it escapes ...
	}                                                                                                                               // ... from root, in which case userland solves it
	long l1 ; //!                                                                                                   data   data_len
	if (dfd==AT_FDCWD)                           l1 = bpf_snprintf( ev->data+n1 , NAME_MAX+1 , "/proc/self/cwd"   , 0      ,0     ) ;
	else               { uint64_t dfd_64 = dfd ; l1 = bpf_snprintf( ev->data+n1 , NAME_MAX+1 , "/proc/self/fd/%d" , &dfd_64,8     ) ; }
	if (l1<=0) { _panic(tv,"cannot call bpf_snprintf") ; return false/*ok*/ ; }
	tv->file_len     = n1 + l1-1        ;
	ev->hdr.flags   |= EBPF_F_SEEN_LNK  ;
	ev->hdr.root_id  = EBPF_ROOT_ID_ABS ;
	return true/*ok*/ ;
Extern :
	ev->hdr.root_id = EBPF_ROOT_ID_EXTERN ;
	return true/*ok*/ ;
NoAccess :
	ev->hdr.root_id = EBPF_ROOT_ID_UNKNOWN ;
	return true/*ok*/ ;
}

static __always_inline bool/*ok*/ _emit_dst( struct task_struct* t , Task* tv , bool is_rename , uint flags ) {
	EbpfEvent* ev = &tv->ev ;
	/**/                             tv->dst_reported  = true            ;
	/**/                             ev->hdr.kind      = EBPF_DST        ;
	if      (!is_rename            ) ev->hdr.flags    |= EBPF_F_DEP_STAT ;
	else if (flags&RENAME_EXCHANGE ) ev->hdr.flags    |= EBPF_F_DEP_ALL  ;
	else if (flags&RENAME_NOREPLACE) ev->hdr.flags    |= EBPF_F_DEP_STAT ;
	return _emit_simple( t , tv ) ;
}

// symlinks traversed during path resolution
// this is called for each traversed symlink, whether in rcu-walk or in ref-walk mode (a resolution may be restarted, in which case links are reported twice)
// the target is available from the inode for short links (those stored in the inode), else it is retrieved by the file system and consumer will have to read it
// note : vfs_get_link is not used by path resolution, which directly calls the file system
static __noinline int _do_follow_link( struct dentry* dentry , struct inode* inode , bool rcu ) {
	struct task_struct* t  = bpf_get_current_task_btf() ;
	Task              * tv = _capturing1(t)             ; if (!tv) return 0 ;
	// deduplicate
	if (dentry==tv->dentry) return 0 ;                                                      // if we have a spurious hit, link has already been reported and we may skip it
	tv->dentry = dentry ;
	//
	int16_t    n_components = _walk( tv , dentry ) ; if (n_components<0) return 0 ;
	EbpfEvent* ev           = &tv->ev              ;
	RootId     root_id      = ev->hdr.root_id      ;
	//
	// manage link
	//
	if (root_id>=EBPF_ROOT_ID_PLAIN) {
		ev->hdr.kind   = EBPF_PATH_RES            ;
		ev->hdr.flags |= EBPF_F_DEP_LNK|EBPF_F_OK ;
		_fill_ev_inode( ev , dentry , true/*full*/ ) ;
		if (!_emit(t,tv,0/*rc*/,true/*expect_exist*/)) return 0 ;
	} else {
		_reset_ev( tv , false/*full*/ ) ;
	}
	//
	// manage target
	//
	const char* target = BPF_CORE_READ( inode , i_link )                       ; if (!target) { tv->last_lnk_root_id = EBPF_ROOT_ID_UNKNOWN ; return 0 ; }
	char*       data   = ev->data                                              ;
	long        n1     = bpf_probe_read_kernel_str( data , PATH_MAX , target ) ; if (n1<=0  ) { tv->last_lnk_root_id = EBPF_ROOT_ID_UNKNOWN ; return 0 ; }
	//
	if (data[0]=='/') {
		tv->last_lnk_root_id = _locate(tv) ;                                                // links during path resolution are never created
	} else {
		uint16_t ndd = _n_dot_dots(ev->data) ;
		if      (ndd>(uint16_t)n_components ) tv->last_lnk_root_id = EBPF_ROOT_ID_UNKNOWN ;
		else if (root_id!=EBPF_ROOT_ID_SUPER) tv->last_lnk_root_id = root_id              ;
		else if (ndd<(uint16_t)n_components ) tv->last_lnk_root_id = EBPF_ROOT_ID_EXTERN  ; // extern if not enough .. to actually reach super dir
		else                                  tv->last_lnk_root_id = EBPF_ROOT_ID_SUPER   ;
	}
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
	/**/                                                 if (rc!=0                                ) return 0 ;                                 // path is not set in that case
	Task         * tv     = _capturing2()              ; if (!tv                                  ) return 0 ;
	EbpfEvent    * ev     = &tv->ev                    ;
	EbpfScEntry    descr  = _get_descr(ev)             ; if (!descr                               ) return 0 ;
	/**/                                                 if (EBPF_SCE_KIND(descr)>=EBPF_SC_HAS_DST) return 0 ;                                 // rename & link are processed in _do_nod2
	struct dentry* dentry = BPF_CORE_READ(path,dentry) ; if (!dentry                              ) return 0 ;
	//
	_capture_solved( tv , dentry ) ;
	return 0 ;
}

// ensure open & co         are tracked before creation in case file is created
// ensure creation in upper are tracked                 in case of overlay
static __always_inline int _do_creat(struct dentry* dentry) {
	struct task_struct* t  = bpf_get_current_task_btf() ;
	Task              * tv = _capturing1(t)             ; if (!tv) return 0 ;
	EbpfEvent         * ev = &tv->ev                    ;
	//
	_capture_solved( tv , dentry ) ;
	ev->hdr.flags |= EBPF_F_CREAT ;
	return 0 ;
}
// no need to duplicate as this is perf only
SEC("fexit/security_inode_create" ) int BPF_PROG( on_inode_create  , struct inode* dir , struct dentry* dentry , umode_t mod       , int rc ) { return _do_creat(dentry) ; }
SEC("fexit/security_inode_copy_up") int BPF_PROG( on_inode_copy_up ,                     struct dentry* dentry , struct cred** new , int rc ) { return _do_creat(dentry) ; }

// no need to duplicate as this is perf only
static __always_inline int _do_file_open( struct file* file , int rc ) {
	struct task_struct* t      = bpf_get_current_task_btf()        ;
	Task              * tv     = _capturing1(t)                    ; if (!tv                                  ) return 0 ;
	EbpfEvent         * ev     = &tv->ev                           ;
	EbpfScEntry         descr  = _get_descr(ev)                    ; if (!descr                               ) return 0 ;
	/**/                                                             if (EBPF_SCE_KIND(descr)>=EBPF_SC_HAS_DST) return 0 ; // rename & link are processed in _do_nod2
	struct dentry     * dentry = BPF_CORE_READ(file,f_path.dentry) ; if (!dentry                              ) return 0 ;
	/**/                                                             if (dentry==tv->dentry                   ) return 0 ; // deduplicate
	//
	_capture_solved( tv , dentry ) ;
	if (EBPF_SCE_KIND(descr)==EBPF_SC_EXEC) {                                                                              // exec may generate several opens, we have to report each of them
		ev->hdr.kind   = EBPF_READ      ;
		ev->hdr.flags |= EBPF_F_DEP_ALL ;
		_emit( t , tv , rc , true/*expect_exist*/ ) ;
	}
	tv->dentry = dentry ;                                                                                                  // for deduplication, after _emit as it clears tv->dentry
	return 0 ;
}
// 2 identical hooks are attached to fight recursion_misses
SEC("fexit/security_file_open") int BPF_PROG( on_file_open1 , struct file* file , int rc ) { return _do_file_open(file,rc) ; }
SEC("fexit/security_file_open") int BPF_PROG( on_file_open2 , struct file* file , int rc ) { return _do_file_open(file,rc) ; }

static __always_inline int _do_nod1(struct dentry* dentry) {
	/**/                        if (!dentry) return 0 ;
	Task * tv = _capturing2() ; if (!tv    ) return 0 ;
	_capture_solved( tv , dentry ) ;
	return 0 ;
}
static __always_inline int _do_nod2( struct dentry* old_dentry , struct dentry* new_dentry , bool is_rename , uint flags ) {
	struct task_struct* t  = bpf_get_current_task_btf() ;
	Task              * tv = _capturing1(t)             ; if (!tv) return 0 ;
	if (!new_dentry                           ) return 0 ;                    // 2-file accesses must report both files in case one is a dir
	if (!_capture_solved(tv,new_dentry)       ) return 0 ;                    // .
	if (tv->ev.hdr.root_id<EBPF_ROOT_ID_REPORT) return 0 ;                    // .
	_emit_dst( t , tv , is_rename , flags ) ;
	if (old_dentry) _capture_solved( tv , old_dentry ) ;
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

static __always_inline bool/*ok*/ _process_2_files( struct task_struct* t , Task* tv , bool is_rename , int dfd1,const char* path1 , int dfd2,const char* path2 , uint flags , int rc ) {
	EbpfEvent* ev = &tv->ev ;
	if (tv->last_lnk_root_id!=EBPF_ROOT_ID_NONE) tv->last_lnk_root_id = EBPF_ROOT_ID_UNKNOWN ; // we dont know if links apply to source or dest
	//
	// handle dest
	//
	if (!tv->dst_reported) {
		if (!_capture_unsolved(t,tv,dfd2,path2,true/*need_extern*/)) return false/*ok*/ ;
		_emit_dst( t , tv , is_rename , flags ) ;
	}
	//
	// handle src
	//
	ev->hdr.flags |= EBPF_F_DEP_ALL | EBPF_F_NO_FOLLOW ;
	if (is_rename) {
		if (flags&RENAME_EXCHANGE) ev->hdr.kind = EBPF_EXCHANGE ;
		else                       ev->hdr.kind = EBPF_RENAME   ;
	} else {
		/**/                         ev->hdr.kind   = EBPF_LINK         ;
		if (flags&AT_SYMLINK_FOLLOW) ev->hdr.flags &= ~EBPF_F_NO_FOLLOW ;
	}
	if (!_capture_unsolved(t,tv,dfd1,path1,true/*need_extern*/)) return false/*ok*/ ;
	return _emit( t , tv , rc , true/*expect_exchange*/ ) ;
}

static __always_inline uint64_t get_arg( uint64_t args[8] , int i , uint64_t dflt ) {
	if (i==EBPF_SCE_NO_ARG) return dflt        ;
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
	Task     * tv = _capturing1(t) ; if (!tv) return 0 ;
	EbpfEvent* ev = &tv->ev        ;
	_reset_ev( tv , true/*full*/ ) ;
	if ( nr<0 || nr>=N_SYSCALLS ) ev->hdr.syscall = 0x7fff ;
	else                          ev->hdr.syscall = nr     ;
	if (is_32) {
		#if HAS_32
			ev->hdr.syscall |= 0x8000 ;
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
	uint32_t            jid = tv->job_id                 ; if ( !jid || jid>=N_JOBS ) return 0 ;                                   // XXX/ : clang bug : use 32-bit
	EbpfJobInfo       * ji  = g_job_infos + jid          ;                                                                         // XXX/ : clang bug : get ji before test on desr to please verifier
	//
	if (ji->finalizing) {
		bpf_send_signal_thread(SIGKILL) ;
		return 0 ;
	}
	//
	EbpfEvent*  ev        = &tv->ev                               ;
	EbpfScEntry descr     = _get_descr(ev)                        ; if (!descr       ) return 0 ;                                  // syscall accesses no file names
	/**/                                                            if (_is_retry(rc)) return 0 ;                                  // error is external, no real action
	uint8_t     sc_kind   = EBPF_SCE_KIND (descr)                 ;
	uint8_t     arg_dfd1  = EBPF_SCE_DFD1 (descr)                 ;
	uint8_t     arg_path1 = EBPF_SCE_PATH1(descr)                 ;
	uint8_t     arg_flgs  = EBPF_SCE_FLAGS(descr)                 ;
	uint64_t    args[8]   = { 0 }                                 ; _fill_args( false/*on_enter*/ , ev->hdr.syscall&0x8000 , args , regs ) ;
	int         flags     = (int)get_arg(args,arg_flgs,0/*dflt*/) ;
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
		uint8_t arg_mod      = EBPF_SCE_MOD (descr) ;
		uint8_t arg_mask     = EBPF_SCE_MASK(descr) ;
		uint8_t no_follow    = EBPF_SCE_NF  (descr) ;
		bool    expect_exist = true                 ;
		//
		switch (sc_kind) {
			case EBPF_SC_NONE      :                                                                                   return 0  ;
			case EBPF_SC_FORBIDDEN : if (!(ji->magic_flags&EBPF_MAGIC_F_FORBIDDEN_OK))_panic(tv,"forbidden syscall") ; return 0  ;
			case EBPF_SC_PATH      : ev->hdr.kind = EBPF_READ    ;                                                     break     ; // ensure userland can depend on necessary symlinks to access file
			case EBPF_SC_READDIR   : ev->hdr.kind = EBPF_READDIR ;                                                     goto Emit ;
			case EBPF_SC_READLINK  : ev->hdr.kind = EBPF_READ    ; ev->hdr.flags |= EBPF_F_DEP_LNK  ;                  break     ;
			case EBPF_SC_UPDATE    : ev->hdr.kind = EBPF_WRITE   ; ev->hdr.flags |= EBPF_F_DEP_STAT ;                  break     ;
			case EBPF_SC_EXEC      : ev->hdr.kind = EBPF_EXEC    ; if (_is_ok(rc)) return 0 ;                          break     ; // if ok, all open files are already reported in on_file_open
			case EBPF_SC_CREAT     : expect_exist = _process_open_flags( ev , O_CREAT|O_WRONLY|O_TRUNC ) ;             goto Emit ;
			case EBPF_SC_OPEN      : expect_exist = _process_open_flags( ev , flags                    ) ;             goto Emit ;
			case EBPF_SC_OPEN2     : {
				struct open_how how ;
				long            rc  = bpf_probe_read_user( &how , sizeof(how) , (void*)get_arg(args,arg_flgs,0/*dflt*/) ) ; if (rc!=0) return 0 ;
				expect_exist = _process_open_flags( ev , (int)how.flags ) ;
			} goto Emit ;
			case EBPF_SC_STAT :
				/**/                                                          ev->hdr.kind   = EBPF_READ       ;
				if      (!_statx_is_read (get_arg(args,arg_mask,-1/*dflt*/))) ev->hdr.flags |= EBPF_F_DEP_STAT ;                   // if a mask is provided, it is a statx call
				else if (!_access_is_read(get_arg(args,arg_mod ,-1/*.   */))) ev->hdr.flags |= EBPF_F_DEP_STAT ;                   // if a mod is provided, it is a access call
				else                                                          ev->hdr.flags |= EBPF_F_DEP_ALL  ;                   // else, it is a stat call and size is accessible
			break ;
			case EBPF_SC_MKNOD :
				switch (get_arg(args,arg_mod,S_IFLNK)&S_IFMT) {                                                                    // if no arg_mod, it's a symlink
					case 0       :                                                                                                 // kernel interprets that as regular file
					case S_IFREG :
					case S_IFLNK : ev->hdr.kind = EBPF_WRITE ; break ;
					default      : ev->hdr.kind = EBPF_READ  ;                                                                     // no managed file is created
				}
				ev->hdr.flags |= EBPF_F_DEP_STAT ;                                                                                 // sensitive to file existence (i.e. must not pre-exist)
			break ;
			case EBPF_SC_UNLINK :
				if ( flags & AT_REMOVEDIR )   ev->hdr.kind = EBPF_READ   ;
				else                        { ev->hdr.kind = EBPF_UNLINK ; ev->hdr.flags |= EBPF_F_DEP_STAT ; }
			break ;
			default : _panic(tv,"bad syscall kind" ) ; return 0 ;                                                                  // defensive
		}
		switch (no_follow) {
			case EBPF_SC_MAY_NO_FOLLOW : no_follow = (flags&AT_SYMLINK_NOFOLLOW)!=0 ; break ;
			case EBPF_SC_MAY_FOLLOW    : no_follow = (flags&AT_SYMLINK_FOLLOW  )==0 ; break ;
			default : ;
		}
		if (no_follow) ev->hdr.flags |= EBPF_F_NO_FOLLOW ;
		else           ev->hdr.flags |= EBPF_F_DEP_LNK   ;
	Emit :
		if ( !_capture_unsolved(t,tv,(int)get_arg(args,arg_dfd1,AT_FDCWD),(const char*)get_arg(args,arg_path1,0/*dflt*/),false/*need_extern*/) ) return 0 ;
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
	Task* tv = _capturing1(t) ; if (!tv                   ) return 0 ;
	/**/                        if (tv->in_io_uring==enter) return 0 ;                             // deduplicate
	if       (enter       ) { _reset_ev(tv,false/*full*/) ; tv->in_io_uring = true  ;            }
	else if (_is_retry(rc)) { _reset_ev(tv,false/*full*/) ; tv->in_io_uring = false ; return 0 ; } // request will be re-issued (typically from a worker)
	return tv ;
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
		EbpfEvent         * ev     = &tv->ev                                             ;                                                                      \
		/**/                                                                                                                                                    \
		ev->hdr.syscall = __NR_##name ;                                                                                                                         \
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
		IoCtx             * io_ctx       = _io_ctx      ( t , tv , &io_ctxs1 , false/*.    */ ) ; if (!io_ctx) goto End ;                                       \
		EbpfEvent         * ev           = &tv->ev                                              ;                                                               \
		bool                expect_exist ;                                                                                                                      \
		if (!_capture_unsolved( t , tv , io_ctx->dfd,io_ctx->path , false/*need_extern*/ )) goto End ;                                                          \
		if (!io_ctx->kind) {                                                                           /* open like syscalls */                                 \
			expect_exist = _process_open_flags( ev , io_ctx->flags ) ;                                                                                          \
		} else {                                                                                                                                                \
			expect_exist   = io_ctx->kind==EBPF_READ ;                                                                                                          \
			ev->hdr.kind   = io_ctx->kind            ;                                                                                                          \
			ev->hdr.flags |= io_ctx->flags           ;                                                                                                          \
		}                                                                                                                                                       \
		_emit( t , tv , rc , expect_exist ) ;                                                                                                                   \
	End :                                                                                                                                                       \
		tv->in_io_uring = false ;                                                                                                                               \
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
		EbpfEvent         * ev      = &tv->ev                                             ;                                                                     \
		/**/                                                                                                                                                    \
		ev->hdr.kind    = EBPF_NOP    ;                                                                                                                         \
		ev->hdr.syscall = __NR_##name ;                                                                                                                         \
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
		IoCtx             * io_ctx1 = _io_ctx      ( t , tv , &io_ctxs1 , false/*.    */ ) ; if (!io_ctx1) goto End ;                                           \
		IoCtx             * io_ctx2 = _io_ctx      ( t , tv , &io_ctxs2 , false/*.    */ ) ; if (!io_ctx2) goto End ;                                           \
		_process_2_files(                                                                                                                                       \
			t , tv                                                                                                                                              \
		,	is_rename                                                                                                                                           \
		,	io_ctx1->dfd , io_ctx1->path                                                                                                                        \
		,	io_ctx2->dfd , io_ctx2->path                                                                                                                        \
		,	io_ctx1->flags                                                                                                                                      \
		,	rc                                                                                                                                                  \
		) ;                                                                                                                                                     \
	End :                                                                                                                                                       \
		tv->in_io_uring = false ;                                                                                                                               \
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
