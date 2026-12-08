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
// - tracepoints (sys_exit, sched_process_fork, sched_process_exit, task_newtask)
// - LSM entry points (security_*), they are global functions called from all the paths we are interested in and they are passed already resolved objects
// - filename_lookup, a global function through which all the syscalls that just resolve a path go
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
#include <errno.h>
#include <sys/syscall.h> // for SYS_* macros

#include "sys_config.h"

#include "syscall_tab.h"

typedef __u8          uint8_t  ;
typedef __u16         uint16_t ;
typedef __u32         uint32_t ;
typedef __u64         uint64_t ;
typedef unsigned int  uint     ;
typedef unsigned long ulong    ;

#include "ebpf_event.h"

#define N_JOBS 4096
#define N_ROOTS 256         // number of allowed roots for each job
typedef EbpfJobId  JobId  ;
typedef EbpfRootId RootId ;

char LICENSE[] SEC("license") = "GPL" ; // required to use GPL-only helpers

#define IO_WORKER    0x10 // task is an io_uring worker
#define ERESTART_MIN 512  // from 512 to 516, the syscall will be restarted
#define ERESTART_MAX 516

#if HAS_32
	#define SYSCALL_32 0x0002 // 32-bit syscall
#endif

#define N_SYSCALLS 512 // all handled syscalls must be less than this

#define HAS_STAMPS bpf_core_enum_value_exists(enum bpf_func_id,BPF_FUNC_ktime_get_tai_ns)

// intitialized at startup by daemon
const volatile uint64_t    Version                          = 0       ; // to ensure jobs connect to the right filter
const volatile EbpfScEntry Syscalls[(1+HAS_32)][N_SYSCALLS] = {{0}}   ; // 0 if syscall is not tracked
const volatile uint32_t    NJobs                            = N_JOBS  ;
const volatile uint32_t    NRoots                           = N_ROOTS ;

//
// globals
//

EbpfJobInfo g_job_infos[N_JOBS] ;
uint64_t    g_seq_id            = 0 ;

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
,	LOC_DEP                                           // repo root or a src dir
,	LOC_TMP
,	LOC_EXTERN
} Loc ;
typedef struct {
	uint64_t   seq_id           ;
	JobId      job_id           ;
	bool       is_tracer        ;                     // true for tracer that launches job
	bool       kernel_task      ;                     // true for threads executing io_uring reqs
	bool       is_job           ;                     // true for root thread of job
	bool       disabled         ;                     // autodep is disabled for this thread (not inherited)
	bool       need_stop        ;
	EbpfRootId last_lnk_root_id ;
	bool       dst_reported     ;                     // true if dest has already been reported
	bool       is_overlay       ;
	uint16_t   file_len         ;                     // len of file name in ev
	EbpfEvent  ev               ;                     // event being built, off-stack as it is large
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
} RootTab ; //!                                                                        val1      val2
static __always_inline RootKey _mk_key1( struct dentry* de         ) { RootKey key = { 1       , (uint64_t)de } ; return key ; }
static __always_inline RootKey _mk_key2( uint64_t h1 , uint64_t h2 ) { RootKey key = { h1&~0x1 ,           h2 } ; return key ; } // ensure no collision with dentry keys

RootTab root_tab SEC(".maps") ;
struct {
	__uint ( type        , BPF_MAP_TYPE_ARRAY_OF_MAPS ) ;
	__uint ( max_entries , N_JOBS                     ) ;
	__type ( key         , uint32_t                   ) ;
	__array( values      , RootTab                    ) ;
} root_tabs SEC(".maps") ;

//
// utils
//

static __always_inline void _fill_args( bool is_32 , uint64_t args[6] , struct pt_regs* regs ) {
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
		args[0] = BPF_CORE_READ(regs,regs[0]) ;
		args[1] = BPF_CORE_READ(regs,regs[1]) ;
		args[2] = BPF_CORE_READ(regs,regs[2]) ;
		args[3] = BPF_CORE_READ(regs,regs[3]) ;
		args[4] = BPF_CORE_READ(regs,regs[4]) ;
		args[5] = BPF_CORE_READ(regs,regs[5]) ;
	#elif defined(TARGET_ARCH_arm)
		args[0] = BPF_CORE_READ(regs,uregs[0]) ;
		args[1] = BPF_CORE_READ(regs,uregs[1]) ;
		args[2] = BPF_CORE_READ(regs,uregs[2]) ;
		args[3] = BPF_CORE_READ(regs,uregs[3]) ;
		args[4] = BPF_CORE_READ(regs,uregs[4]) ;
		args[5] = BPF_CORE_READ(regs,uregs[5]) ;
	#elif defined(TARGET_ARCH_s390x) || defined(TARGET_ARCH_s390)
		args[0] = BPF_CORE_READ(regs,gprs[2]) ;
		args[1] = BPF_CORE_READ(regs,gprs[3]) ;
		args[2] = BPF_CORE_READ(regs,gprs[4]) ;
		args[3] = BPF_CORE_READ(regs,gprs[5]) ;
		args[4] = BPF_CORE_READ(regs,gprs[6]) ;
		args[5] = BPF_CORE_READ(regs,gprs[7]) ;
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

static __always_inline void _handle_err( EbpfEvent* ev , int rc , bool expect_exist ) {         // expect_exist is valid only if flgs&EBPF_F_DEP_STAT
	if (_is_ok(rc)) {
		ev->hdr.flags |= EBPF_F_OK ;
		if ( (ev->hdr.flags&EBPF_F_DEP_STAT) && ev->hdr.file_kind==EBPF_FILE_UNKNOWN ) {
			if (expect_exist) ev->hdr.file_kind = EBPF_FILE_EXIST   ;
			else              ev->hdr.file_kind = EBPF_FILE_NO_FILE ;
		}
		return ;
	}
	bool update_file = ev->hdr.file_kind==EBPF_FILE_UNKNOWN && ev->hdr.kind<EBPF_2 ;            // if 2-file, dont know to which file error applies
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
		case   -ETXTBSY      : if (update_file) ev->hdr.file_kind = EBPF_FILE_EXIST   ; break ;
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
		case   -ENOTSUP      :                  ev->hdr.kind      = EBPF_NOP          ; break ; // these imply no file access
		//case -EOPNOTSUPP   : ==-ENOTSUP
		default            : ;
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
	uint64_t    hash1      ;                                                    // hash1/hash2 provide a 127-bit crc, should be enough to ensure no collision, even with FNV
	uint64_t    hash2      ;
	uint8_t     n_dots     ;                                                    // number of . seen in current components (if 3, not empty, . or ..)
	EbpfRootId  root_id    ;
	bool        is_overlay ;
} LocateCtx ;
static __always_inline void _locate_fnv_add( LocateCtx* ctx , char v ) {
	{ uint64_t* hash = &ctx->hash1 ; *hash = (*hash^v) * 0x00000100000001b3 ; } // FNV-64 prime
	{ uint64_t* hash = &ctx->hash2 ; *hash = (*hash^v) * 0x00000100000001b3 ; } // .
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
					c->hash1   = 0                    ;
					c->hash2   = 0                    ;
					return true /*stop*/ ;
				default : ;
			}
			if (c->root_tab) {
				RootKey       key = _mk_key2(c->hash1,c->hash2)               ;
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
	uint32_t     jid      = tv->job_id                               ;
	void*        root_tab = bpf_map_lookup_elem( &root_tabs , &jid ) ; if (!root_tab) return EBPF_ROOT_ID_UNKNOWN ;
	EbpfJobInfo* ji       = g_job_infos+(jid<N_JOBS?jid:0)           ;                                              // please verifier
	//
	LocateCtx ctx = {
		.file     = tv->ev.data
	,	.root_tab = root_tab
	,	.hash1    = ji->fnv_seed1,.hash2=ji->fnv_seed2
	,	.n_dots   = 3                                                                                               // process initial /
	,	.root_id  = EBPF_ROOT_ID_EXTERN
	} ;
	bpf_loop( PATH_MAX , _locate_step , &ctx , 0/*flags*/ ) ;
	tv->is_overlay |= ctx.is_overlay ;
	return ctx.root_id ;
}
static __always_inline RootKey _root_key( const char* file , uint32_t job_id ) {
	uint32_t     jid  = job_id                                                                               ;
	EbpfJobInfo* ji   = g_job_infos+(jid<N_JOBS?jid:0)                                                       ;      // please verifier
	LocateCtx    ctx  = { .file=file , .root_tab=0 , .hash1=ji->fnv_seed1,.hash2=ji->fnv_seed2 , .n_dots=3 } ;      // n_dots=3 to process initial /
	bpf_loop( PATH_MAX , _locate_step , &ctx , 0/*flags*/ ) ;
	return _mk_key2( ctx.hash1 , ctx.hash2 ) ;
}

static __always_inline pid_t _get_ptid( struct task_struct *t , bool get_pid ) {
	struct pid* pid ;
	if (get_pid) pid = BPF_CORE_READ( t , group_leader,thread_pid ) ;
	else         pid = BPF_CORE_READ( t ,              thread_pid ) ;
	if (!pid) return 0 ;
	uint level = BPF_CORE_READ( pid , level ) ;
	return BPF_CORE_READ( pid , numbers[level].nr ) ;
} //!                                                                               get_pid
static __always_inline pid_t _get_pid(struct task_struct *t) { return _get_ptid( t , true  ) ; }
static __always_inline pid_t _get_tid(struct task_struct *t) { return _get_ptid( t , false ) ; }

//
// emission
//

static __always_inline void _reset_ev(Task* tv) {
	EbpfEvent* ev      = &tv->ev         ;
	uint32_t   key     = ev->hdr.key     ;         // empty event, but keep these field
	uint16_t   syscall = ev->hdr.syscall ;         // .
	//
	if (ev->hdr.kind>=EBPF_SYSCALL) {              // reset syscall-wide infos at end of syscall
		tv->last_lnk_root_id = EBPF_ROOT_ID_NONE ;
		tv->need_stop        = false             ;
		tv->is_overlay       = false             ;
		tv->dst_reported     = false             ;
	}
	tv->file_len = 0                                                                             ;
	ev->hdr      = (EbpfEventHdr){ .key=key , .root_id=EBPF_ROOT_ID_UNKNOWN , .syscall=syscall } ;
}

// push tv->ev to the ring buffer of its job, if the job is gone, the event is dropped
static __noinline bool/*ok*/ _emit( struct task_struct* t , Task* tv , int rc , bool expect_exist ) {                         // expect_exist is valid only if flgs&EBPF_F_DEP_STAT
	/**/                                                                   if ( tv->is_tracer          ) return false/*ok*/ ; // defensive
	uint32_t      jid         = tv->job_id                               ; if ( !jid || jid>=N_JOBS    ) return false/*. */ ; // 32-bits to access ring_bufs
	EbpfJobInfo*  ji          = g_job_infos + jid                        ; if ( ji->seq_id!=tv->seq_id ) return false/*. */ ;
	EbpfEvent  *  ev          = &tv->ev                                  ;
	EbpfEventKind kind        = ev->hdr.kind                             ; if ( !kind                  ) return true /*. */ ;
	uint32_t      sz          = sizeof(EbpfEventHdr)                     ;
	void*         rb          = bpf_map_lookup_elem( &ring_bufs , &jid ) ; if (!rb                     ) return false/*. */ ;
	bool          syscall_end = kind>=EBPF_SYSCALL                       ;
	bool          stop        = false                                    ;
	if (kind>=EBPF_HAS_DATA) {
		// manage sz
		sz += tv->file_len ; if (sz>=sizeof(EbpfEvent)) return false/*ok*/ ;                                                  // please verifier
		if (kind==EBPF_PANIC) goto Send ;
		if (kind>EBPF_NOP   ) {
			// filter out useless reports
			if      ( ev->hdr.root_id<EBPF_ROOT_ID_REPORT  ) ev->hdr.kind = kind = EBPF_NOP ;
			else if ( kind==EBPF_READDIR && ji->readdir_ok ) ev->hdr.kind = kind = EBPF_NOP ;
			else {
				_handle_err( ev , rc , expect_exist ) ;
				// manage timestamp
				if (HAS_STAMPS) ev->hdr.access.stamp_ns = bpf_ktime_get_tai_ns() ;
			}
		}
		// manage stop
		if (kind!=EBPF_NOP) {
			if ( ev->hdr.root_id  ==EBPF_ROOT_ID_ABS           ) tv->is_overlay |= ji->is_overlay ;                           // be pessimistic if we dont know where we are
			if ( ev->hdr.file_kind!=EBPF_FILE_NONE             ) stop           |= tv->is_overlay ;                           // must probe each upper/lower for file existence in userland
			if ( kind==EBPF_EXEC && !(ev->hdr.flags&EBPF_F_OK) ) stop            = true           ;                           // must walk interpreter chain                    in userland
			if ( kind>EBPF_NOP || kind==EBPF_DST )
				stop |=
					ev->hdr.file_kind==EBPF_FILE_UNKNOWN                                                                      // file has to be stat'ed
				||	ev->hdr.flags&EBPF_F_SEEN_LNK                                                                             // path reconstruction is not trivial
				||	ev->hdr.file_kind==EBPF_FILE_DIR && (kind>=EBPF_2||kind==EBPF_DST)                                        // a dir may have to or certainly must be listed
				;
		}
		if (stop) {
			if      (BPF_CORE_READ(t,flags)&IO_WORKER)   stop = false ;                                                       // io_uring worker threads cannot be stopped (best effort)
			else if (kind<EBPF_SYSCALL               ) { stop = false ; tv->need_stop = true ; }                              // stop at end of syscall
		}
		if (kind>=EBPF_SYSCALL) {
			if (tv->need_stop) {
				stop = true ;
			} else if (!stop) {
				int room = RING_BUF_SZ - (int32_t)bpf_ringbuf_query( rb , BPF_RB_AVAIL_DATA ) ;
				if (room<RING_BUF_MARGIN) stop = true ;                                                                       // force stop if ring buf has not enough room
			}
		}
	}
Send :
	if ( kind!=EBPF_NOP || stop ) {
		if (stop) {
			if (kind==EBPF_NOP) ev->hdr.kind   = EBPF_NONE   ;
			/**/                ev->hdr.flags |= EBPF_F_STOP ;                                                                // tell userland to continue thread
			bpf_send_signal_thread(SIGSTOP) ;                                                                                 // and stop it
		}
		if (bpf_ringbuf_output(rb,ev,sz,0/*flags*/)!=0) {
			if (stop) bpf_send_signal_thread(SIGCONT) ;                                                                       // continue thread as userland has not been told to do so
			ji->seq_id = 0 ;                                                                                                  // dont emit any further, in particular dont emit job end
			return false/*ok*/ ;
		}
	}
	// clean up
	_reset_ev(tv) ;
	return true/*ok*/ ;
}
static __always_inline bool/*ok*/ _emit_simple( struct task_struct* t , Task* tv ) {                                          // to use when rc/expect_exist is useless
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

// handle magic reqs
SEC("tp/syscalls/sys_enter_symlinkat")
int on_sys_enter_symlinkat(struct trace_event_raw_sys_enter* ctx) {
	int                 fd    = (int        )ctx->args[1/*newdirfd*/]                      ; if (fd!=EBPF_MAGIC_FD        ) return 0 ;
	const char*         name  = (const char*)ctx->args[2/*linkpath*/]                      ;
	void              * value = (void*      )ctx->args[0/*target  */]                      ;
	struct task_struct* t     = bpf_get_current_task_btf()                                 ;
	EbpfMagicReq        req   ;
	long                rc    = bpf_probe_read_user( &req , sizeof(EbpfMagicReq) , value ) ; if (rc!=0                    ) return 0 ;
	/**/                                                                                     if (req.magic!=EBPF_MAGIC_VAL) return 0 ; // avoid plain user code to trigger our magic by chance
	if (req.proc==EBPF_MAGIC_REGISTER) {
		/**/                                                                                                  if ( req.register_.version!=Version ) return 0 ; // not the right filter
		uint32_t     jid = req.register_.job_id                                                             ; if ( !jid || jid>=N_JOBS            ) return 0 ; // XXX/ : clang seems to bug with ...
		EbpfJobInfo* ji  = g_job_infos + jid                                                                ;                                                  // ... 16-bit indexes
		Task       * tv  = bpf_task_storage_get( &tasks , t , 0/*value*/ , BPF_LOCAL_STORAGE_GET_F_CREATE ) ; if ( !tv                            ) return 0 ;
		//
		tv->seq_id     = ++g_seq_id                     ;                                                                                                      // 0 is reserved to mean no seq id
		tv->job_id     = jid                            ;
		tv->is_tracer  = true                           ;                                                                                                      // jobs are registered by tracer
		tv->ev.hdr.key = (uint32_t)BPF_CORE_READ(t,pid) ;                                                                                                      // pid field is actually the tid
		ji->fnv_seed1  = bpf_get_prandom_u32()          ; ji->fnv_seed1 = (ji->fnv_seed1<<32) | bpf_get_prandom_u32() ;                                        // random 64-bits
		ji->fnv_seed2  = bpf_get_prandom_u32()          ; ji->fnv_seed2 = (ji->fnv_seed2<<32) | bpf_get_prandom_u32() ;                                        // .
		ji->readdir_ok = req.register_.readdir_ok       ;
		ji->seq_id     = tv->seq_id                     ;
		return 0 ;
	}
	Task* tv = bpf_task_storage_get( &tasks , t , 0/*value*/ , 0/*flags*/ ) ; if (!tv) return 0 ;       // note : do not consider disabled to manipulate disabled
	switch (req.proc) {
		case EBPF_MAGIC_DISABLE : tv->disabled = true  ; break ;
		case EBPF_MAGIC_ENABLE  : tv->disabled = false ; break ;
		case EBPF_MAGIC_JOB     :
			if (!tv->is_tracer) return 0 ;                                                              // called from tracee, but before this call, it used to be tracer
			tv->is_tracer   = false          ;
			tv->is_job      = true           ;
			tv->ev.hdr.kind = EBPF_JOB_START ;
			_emit_simple( t , tv ) ;
		break ;
		case EBPF_MAGIC_ROOT : {
			if (!tv->is_tracer) return 0 ;
			uint32_t     jid      = tv->job_id                                     ; if (jid>=N_JOBS) return 0 ;
			EbpfJobInfo* ji       = g_job_infos + jid                              ;
			void*        root_tab = bpf_map_lookup_elem( &root_tabs , &jid )       ; if (!root_tab  ) return 0 ;
			bool         is_plain = req.root.root_info.root_id>=EBPF_ROOT_ID_PLAIN ;
			//
			ji->is_overlay |= req.root.root_info.is_overlay ;                                           // maintain max of is_overlay fields to be pessimistic in cases where we dont know where we are
			//
			{	// register in dentry based map
				struct dentry* dentry = dentry_from_fd( t , req.root.fd ) ; if (!dentry) break ;
				RootKey        key    = _mk_key1(dentry)                  ;
				//
				bpf_map_update_elem( root_tab , &key , &req.root.root_info , BPF_NOEXIST ) ;
			}
			{	// register in path based map
				// XXX/ : bpf_probe_read_user_str returns 0 for an empty input
				long    n1  = bpf_probe_read_user_str( tv->ev.data , PATH_MAX , name ) ; if (n1<0                )                                           break    ;
				RootKey key = _root_key( tv->ev.data , jid )                           ; if (!key.val1&&!key.val2) { _panic(tv,"root dir must be canonic") ; return 0 ; }
				//
				bpf_map_update_elem( root_tab , &key , &req.root.root_info , is_plain?0:BPF_NOEXIST ) ; // in case of hash clash : better to be pessimistic (spurious deps instead of missing deps)
			}
		} break ;
		default : ;
	}
    return 0 ;
}

static __always_inline int _new_task( struct task_struct* parent , struct task_struct* child , bool kernel_task ) {
	Task* ptv = bpf_task_storage_get( &tasks , parent , 0/*value*/ , 0/*flags*/                     ) ; if (!ptv)                                              return 0 ;
	Task* ctv = bpf_task_storage_get( &tasks , child  , 0/*.    */ , BPF_LOCAL_STORAGE_GET_F_CREATE ) ; if (!ctv) { _panic(ptv,"cannot create thread entry") ; return 0 ; }
	//
	ctv->seq_id           = ptv->seq_id                        ;
	ctv->job_id           = ptv->job_id                        ;
	ctv->is_tracer        = ptv->is_tracer                     ;
	ctv->kernel_task      = kernel_task                        ;
	ctv->ev.hdr.key       = (uint32_t)BPF_CORE_READ(child,pid) ; // pid field is actually the tid
	ctv->ev.hdr.kind      = EBPF_THREAD_START                  ;
	ctv->ev.hdr.start.pid = _get_pid(child)                    ;
	ctv->ev.hdr.start.tid = _get_tid(child)                    ;
	if (
		!kernel_task
	&&		BPF_CORE_READ( child  , group_leader,thread_pid )
		!=	BPF_CORE_READ( parent , group_leader,thread_pid )
	) ctv->ev.hdr.kind = EBPF_PROC_START ;
	//
	_emit_simple( child , ctv ) ;
	return 0 ;
}

// a new thread or process inherits the job of its creator
// sched_process_fork is called once creation is sure to succeed, so there will be a corresponding sched_process_exit
SEC("tp_btf/sched_process_fork")
int BPF_PROG( on_fork , struct task_struct* parent , struct task_struct* child ) {
	return _new_task( parent , child , false/*kernel_task*/ ) ;
}

// io_uring workers are not created through fork, hence they are not seen above
// they are not announced as their creation may still fail (but their end is), they just need to belong to the job
SEC("tp_btf/task_newtask")
int BPF_PROG( on_newtask , struct task_struct* child , uint64_t clone_flags ) {
	if (!(BPF_CORE_READ(child,flags)&IO_WORKER)) return 0 ;
	struct task_struct* parent = bpf_get_current_task_btf() ;
	return _new_task( parent , child , true/*kernel_task*/ ) ;
}

// if a thread is killed while processing a syscall, its captures are never closed : nobody can depend on such accesses
SEC("tp_btf/sched_process_exit")
int BPF_PROG( on_exit , struct task_struct* t ) {
	Task     * tv = bpf_task_storage_get( &tasks , t , 0/*value*/ , 0/*flags*/ ) ; if (!tv) return 0 ;
	EbpfEvent* ev = &tv->ev                                                      ;
	if      (tv->is_job                           ) ev->hdr.kind = EBPF_JOB_END    ;
	else if (BPF_CORE_READ(t,signal,nr_threads)==1) ev->hdr.kind = EBPF_PROC_END   ;
	else                                            ev->hdr.kind = EBPF_THREAD_END ;
	_emit_simple( t , tv ) ;
	if (tv->is_job) {
		uint32_t jid = tv->job_id ; if ( !jid || jid>=N_JOBS ) return 0 ; // XXX/ : clang seems to bug with 16-bits indexes
		g_job_infos[jid].seq_id = 0 ;                                     // defensive : ensure no further messages
	}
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
	uint32_t   jid      = tv->job_id                               ;
	void*      root_tab = bpf_map_lookup_elem( &root_tabs , &jid ) ; if (!root_tab) return -1 ;
	ev->hdr.root_id = EBPF_ROOT_ID_UNKNOWN ;
	WalkCtx ctx = {
		.root_tab     = root_tab
	,	.dentry       = dentry
	,	.tv           = tv
	,	.n_components = 0
	,	.off          = tv->file_len // append to whatever is already there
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
static __always_inline void _fill_ev_inode( EbpfEvent* ev , struct dentry* dentry ) {
	struct inode* inode = BPF_CORE_READ( dentry , d_inode ) ; if (!inode) { ev->hdr.file_kind = EBPF_FILE_NO_FILE ; return ; }
	umode_t       mode  = BPF_CORE_READ( inode  , i_mode  ) ;
	//
	if      ((mode&S_IFMT)==S_IFREG) ev->hdr.file_kind = mode&S_IXALL ? EBPF_FILE_EXE : EBPF_FILE_REG ;
	else if ((mode&S_IFMT)==S_IFLNK) ev->hdr.file_kind = EBPF_FILE_LNK                                ;
	else                             ev->hdr.file_kind = EBPF_FILE_NO_FILE                            ;
	ev->hdr.access.size = BPF_CORE_READ( inode , i_size ) ;
	#define MTIME_NS(in,sec,nsec) (uint64_t)BPF_CORE_READ(in,sec)*1000000000 + BPF_CORE_READ(in,nsec)
	if      (HAS_FIELD(inode___v611,i_mtime_sec     )) ev->hdr.access.mtime_ns = MTIME_NS( (struct inode___v611*)inode , i_mtime_sec      , i_mtime_nsec      ) ;
	else if (HAS_FIELD(inode___v66 ,__i_mtime.tv_sec)) ev->hdr.access.mtime_ns = MTIME_NS( (struct inode___v66 *)inode , __i_mtime.tv_sec , __i_mtime.tv_nsec ) ;
	else if (HAS_FIELD(inode___old ,i_mtime.tv_sec  )) ev->hdr.access.mtime_ns = MTIME_NS( (struct inode___old *)inode , i_mtime.tv_sec   , i_mtime.tv_nsec   ) ;
	#undef MTIME_NS
}

//
// captures
//

static __noinline bool/*ok*/ _capture_solved( Task* tv , struct dentry* dentry ) {
	EbpfEvent* ev           = &tv->ev              ; if (ev->hdr.file_kind) return true /*ok*/ ; // already solved
	int16_t    n_components = _walk( tv , dentry ) ; if (n_components<0   ) return false/*. */ ; // panic
	//
	if      (ev->hdr.root_id>=EBPF_ROOT_ID_PLAIN) _fill_ev_inode( ev , dentry ) ;
	else                                          ev->hdr.file_kind  = EBPF_FILE_UNKNOWN ;
	/**/                                          ev->hdr.flags     |= EBPF_F_CANON      ;
	return true/*ok*/ ;
}

// capture a path that could not be resolved : the path as provided by the user and the dir it is relative to
static __noinline bool/*ok*/ _capture_unsolved( struct task_struct* t , Task* tv , int dfd,const char* path , bool need_extern ) {
	EbpfEvent* ev      = &tv->ev                                 ;
	bool       no_lnks = tv->last_lnk_root_id==EBPF_ROOT_ID_NONE ;
	long       n1      = 0                                       ;                                                             // includes terminating null
	uint16_t   ndd     = 0                                       ;
	//
	if ( ev->hdr.file_kind && (!need_extern||ev->hdr.root_id>=EBPF_ROOT_ID_REPORT) ) return true/*ok*/ ;                       // file is already known
	//
	if (path) {
		if (tv->kernel_task) n1 = bpf_probe_read_kernel_str( ev->data , PATH_MAX , path ) ;                                    // XXX/ : returns 0 for an empty path
		else                 n1 = bpf_probe_read_user_str  ( ev->data , PATH_MAX , path ) ;                                    // .
		if (n1<=0) {
			if (n1==0) {
				n1 = 1 ;                                                                                                       // the true length of path including terminating null
			} else {
				if ( tv->kernel_task || (ev->hdr.flags&EBPF_F_OK) ) { _panic(tv,"cannot access path") ; return false/*ok*/ ; } // page is not resident any more, cannot do anything but report it
				goto NoAccess ;                                                                                                // path was never accessible
			}
		}
		ndd = _n_dot_dots(ev->data) ;
	}
	ev->hdr.file_kind = EBPF_FILE_UNKNOWN ;
	//
	if ( !no_lnks                                                                      ) ev->hdr.flags |= EBPF_F_SEEN_LNK ;
	if ( !need_extern && tv->last_lnk_root_id<EBPF_ROOT_ID_REPORT && ndd!=(uint16_t)-1 ) goto Extern ;
	if ( n1>0 && ev->data[0]=='/' ) {                                                                                          // absolute path, no dfd interpretation
		if ( !need_extern && no_lnks && _locate(tv)<EBPF_ROOT_ID_REPORT ) goto Extern ;
		ev->hdr.root_id = EBPF_ROOT_ID_ABS ;
		tv->file_len    = (uint16_t)n1-1   ;                                                                                   // exclude terminating null
		return true/*ok*/ ;
	}
	// relative path, interpret dfd
	tv->file_len = (uint16_t)n1 ;                                                                                              // prepare walk after relative path
	struct dentry* dentry       = dentry_from_fd( t , dfd ) ; if (!dentry       ) goto NoAccess      ;                         // if dfd is closed : no access
	int16_t        n_components = _walk( tv , dentry )      ; if (n_components<0) return false/*ok*/ ;
	switch (ev->hdr.root_id) {
		case EBPF_ROOT_ID_EXTERN : if ( !need_extern && no_lnks && ndd<=(uint16_t)n_components ) goto Extern ; else break ;    // if we did not escape from extern root
		case EBPF_ROOT_ID_SUPER  : if ( !need_extern && no_lnks && ndd< (uint16_t)n_components ) goto Extern ; else break ;    // if we do not actually reach super-dir
		default                  : return true/*ok*/ ;                                                                         // we know where we are, path is correct
	}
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
SEC("fentry/security_inode_follow_link")
int BPF_PROG( on_follow_link , struct dentry* dentry , struct inode* inode , bool rcu ) {
	struct task_struct* t            = bpf_get_current_task_btf() ;
	Task              * tv           = _capturing1(t)             ; if (!tv           ) return 0 ;
	int16_t             n_components = _walk( tv , dentry )       ; if (n_components<0) return 0 ;
	EbpfEvent         * ev           = &tv->ev                    ;
	RootId              root_id      = ev->hdr.root_id            ;
	//
	// manage link
	//
	if (root_id>=EBPF_ROOT_ID_PLAIN) {
		ev->hdr.kind   = EBPF_PATH_RES            ;
		ev->hdr.flags |= EBPF_F_DEP_LNK|EBPF_F_OK ;
		_fill_ev_inode( ev , dentry ) ;
		if (!_emit(t,tv,0/*rc*/,true/*expect_exist*/)) return 0 ;
	} else {
		_reset_ev(tv) ;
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

// all the syscalls that just resolve a path go through filename_lookup : stat, access, readlink, chmod, truncate, chdir, source of link, ...
// when it succeeds, path is the resolved object, and nothing has been modified yet
SEC("fexit/filename_lookup")
int BPF_PROG( on_filename_lookup_entry , int dfd , struct filename* name , unsigned flags , struct path* path , struct path* root , int rc ) {
	Task         * tv     = _capturing2()              ; if (!tv                                  ) return 0 ;
	EbpfEvent    * ev     = &tv->ev                    ;
	EbpfScEntry    descr  = _get_descr(ev)             ; if (!descr                               ) return 0 ;
	/**/                                                 if (EBPF_SCE_KIND(descr)>=EBPF_SC_HAS_DST) return 0 ; // rename & link are processed in _do_nod2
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
SEC("fexit/security_inode_create" ) int BPF_PROG( on_inode_create  , struct inode* dir , struct dentry* dentry , umode_t mod       , int rc ) { return _do_creat(dentry) ; }
SEC("fexit/security_inode_copy_up") int BPF_PROG( on_inode_copy_up ,                     struct dentry* dentry , struct cred** new , int rc ) { return _do_creat(dentry) ; }

SEC("fexit/security_file_open")
int BPF_PROG( on_file_open , struct file* file , int rc ) {
	struct task_struct* t      = bpf_get_current_task_btf()        ;
	Task              * tv     = _capturing1(t)                    ; if (!tv                                  ) return 0 ;
	EbpfEvent         * ev     = &tv->ev                           ;
	EbpfScEntry         descr  = _get_descr(ev)                    ; if (!descr                               ) return 0 ;
	/**/                                                             if (EBPF_SCE_KIND(descr)>=EBPF_SC_HAS_DST) return 0 ; // rename & link are processed in _do_nod2
	struct dentry     * dentry = BPF_CORE_READ(file,f_path.dentry) ; if (!dentry                              ) return 0 ;
	//
	_capture_solved( tv , dentry ) ;
	if (EBPF_SCE_KIND(descr)==EBPF_SC_EXEC) {                                                                              // exec may generate several opens, we have to report each of them
		ev->hdr.kind   = EBPF_READ      ;
		ev->hdr.flags |= EBPF_F_DEP_ALL ;
		_emit( t , tv , rc , true/*expect_exist*/ ) ;
	}
	return 0 ;
}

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
SEC("fexit/security_path_mkdir"  ) int BPF_PROG( on_path_mkdir   , struct path* d ,struct dentry* e                                               ) { return _do_nod1(e            ) ; }
SEC("fexit/security_path_mknod"  ) int BPF_PROG( on_path_mknod   , struct path* d ,struct dentry* e                                               ) { return _do_nod1(e            ) ; }
SEC("fexit/security_path_rmdir"  ) int BPF_PROG( on_path_rmdir   , struct path* d ,struct dentry* e                                               ) { return _do_nod1(e            ) ; }
SEC("fexit/security_path_symlink") int BPF_PROG( on_path_symlink , struct path* d ,struct dentry* e                                               ) { return _do_nod1(e            ) ; }
SEC("fexit/security_path_unlink" ) int BPF_PROG( on_path_unlink  , struct path* d ,struct dentry* e                                               ) { return _do_nod1(e            ) ; }
SEC("fexit/security_path_link"   ) int BPF_PROG( on_path_link    ,                 struct dentry* oe , struct path* nd,struct dentry* ne          ) { return _do_nod2(oe,ne,false,0) ; }
SEC("fexit/security_path_rename" ) int BPF_PROG( on_path_rename  , struct path* od,struct dentry* oe , struct path* nd,struct dentry* ne , uint f ) { return _do_nod2(oe,ne,true ,f) ; }

//
// end of syscalls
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

SEC("tp_btf/sys_enter")
int BPF_PROG( on_sys_enter , struct pt_regs* regs , long nr ) {
	struct task_struct* t  = bpf_get_current_task_btf() ;
	Task              * tv = _capturing1(t)             ; if (!tv) return 0 ;
	EbpfEvent         * ev = &tv->ev                    ;
	_reset_ev(tv) ;
	#if defined(TARGET_ARCH_x86_64)
		nr &= ~X32_SYSCALL_BIT ;    // x32 has no effect on data structures we are sensitive to
	#endif
	if ( nr<0 || nr>=N_SYSCALLS ) ev->hdr.syscall = 0x7fff ;
	else                          ev->hdr.syscall = nr     ;
	#if HAS_32
		if (BPF_CORE_READ(t,thread_info.status)&SYSCALL_32) ev->hdr.syscall |= 0x8000 ;
	#endif
	return 0 ;
}

SEC("tp_btf/sys_exit")
int BPF_PROG( on_sys_exit , struct pt_regs* regs , long rc ) {
	struct task_struct* t         = bpf_get_current_task_btf()            ;
	Task              * tv        = _capturing1(t)                        ; if ( !tv         ) return 0 ;
	EbpfEvent         * ev        = &tv->ev                               ;
	EbpfScEntry         descr     = _get_descr(ev)                        ; if (!descr       ) return 0 ;              // syscall accesses no file names
	/**/                                                                    if (_is_retry(rc)) return 0 ;              // error is external, no real dependency nor action
	uint8_t             sc_kind   = EBPF_SCE_KIND (descr)                 ;
	uint8_t             arg_dfd1  = EBPF_SCE_DFD1 (descr)                 ;
	uint8_t             arg_path1 = EBPF_SCE_PATH1(descr)                 ;
	uint8_t             arg_flgs  = EBPF_SCE_FLAGS(descr)                 ;
	uint64_t            args[8]   = { 0 }                                 ; _fill_args( ev->hdr.syscall&0x8000 , args , regs ) ;
	int                 flags     = (int)get_arg(args,arg_flgs,0/*dflt*/) ;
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
			case EBPF_SC_NONE      :                                  return 0 ;
			case EBPF_SC_FORBIDDEN : _panic(tv,"forbidden syscall") ; return 0 ;
			case EBPF_SC_PATH      : ev->hdr.kind = EBPF_READ    ;                                         break     ; // report so userland can depend on necessary symlinks ...
			case EBPF_SC_READDIR   : ev->hdr.kind = EBPF_READDIR ;                                         goto Emit ; // ... to access file
			case EBPF_SC_READLINK  : ev->hdr.kind = EBPF_READ    ; ev->hdr.flags |= EBPF_F_DEP_LNK  ;      break     ;
			case EBPF_SC_UPDATE    : ev->hdr.kind = EBPF_WRITE   ; ev->hdr.flags |= EBPF_F_DEP_STAT ;      break     ;
			case EBPF_SC_EXEC      : ev->hdr.kind = EBPF_EXEC    ; if (_is_ok(rc)) return 0 ;              break     ; // if ok, all open files are already reported in on_file_open
			case EBPF_SC_CREAT     : expect_exist = _process_open_flags( ev , O_CREAT|O_WRONLY|O_TRUNC ) ; goto Emit ;
			case EBPF_SC_OPEN      : expect_exist = _process_open_flags( ev , flags                    ) ; goto Emit ;
			case EBPF_SC_OPEN2     : {
				struct open_how how ;
				long            rc  = bpf_probe_read_user( &how , sizeof(how) , (void*)get_arg(args,arg_flgs,0/*dflt*/) ) ; if (rc!=0) return 0 ;
				expect_exist = _process_open_flags( ev , (int)how.flags ) ;
			} goto Emit ;
			case EBPF_SC_STAT :
				/**/                                                          ev->hdr.kind   = EBPF_READ       ;
				if      (!_statx_is_read (get_arg(args,arg_mask,-1/*dflt*/))) ev->hdr.flags |= EBPF_F_DEP_STAT ;       // if a mask is provided, it is a statx call
				else if (!_access_is_read(get_arg(args,arg_mod ,-1/*.   */))) ev->hdr.flags |= EBPF_F_DEP_STAT ;       // if a mod is provided, it is a access call
				else                                                          ev->hdr.flags |= EBPF_F_DEP_ALL  ;       // else, it is a stat call and size is accessible
			break ;
			case EBPF_SC_MKNOD :
				switch (get_arg(args,arg_mod,S_IFLNK)) {                                                               // if no arg_mod, it's a symlink
					case S_IFREG :
					case S_IFLNK : ev->hdr.kind = EBPF_WRITE ; break ;
					default      : ev->hdr.kind = EBPF_READ  ;                                                         // no managed file is created
				}
				ev->hdr.flags |= EBPF_F_DEP_STAT ;                                                                     // sensitive to file existence (i.e. must not pre-exist)
			break ;
			case EBPF_SC_UNLINK :
				if ( flags & AT_REMOVEDIR )   ev->hdr.kind = EBPF_READ   ;
				else                        { ev->hdr.kind = EBPF_UNLINK ; ev->hdr.flags |= EBPF_F_DEP_STAT ; }
			break ;
			default : _panic(tv,"bad syscall kind" ) ; return 0 ;                                                      // defensive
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

typedef struct {
    uint32_t key             ;
	bool     active          ;
	bool     no_follow       ;
	uint     flags           ;
	int      dfd1            ;
	int      dfd2            ;
    char     path1[PATH_MAX] ;
    char     path2[PATH_MAX] ;
} IoCtx ;
struct {
	__uint( type        , BPF_MAP_TYPE_PERCPU_ARRAY ) ;
	__uint( max_entries , 1                         ) ;
	__type( key         , uint32_t                  ) ;
	__type( value       , IoCtx                     ) ;
} io_ctxs SEC(".maps") ;
static __always_inline IoCtx* get_io_ctx(Task* tv) {
    uint32_t i = 0 ;
    IoCtx* ctx = bpf_map_lookup_elem( &io_ctxs, &i ) ; if (!ctx) return 0 ;
	return ctx ;
}

static __always_inline Task* _capturing_io( struct task_struct* t , int rc ) {
	Task* tv = _capturing1(t) ; if (!tv) return 0 ;
	if (_is_retry(rc)) {                            // request will be re-issued (typically from a worker)
		tv->ev.hdr.kind = EBPF_NOP ;
		_reset_ev(tv) ;
		return 0 ;
	}
	return tv ;
}

// /!\ in kernels>=7.0, filename is no longer available at fexit time, so we must record it at fentry time

struct delayed_filename___v70 {
	struct filename* __incomplete_filename ;
} __attribute__((preserve_access_index)) ;

#define MK_ACCESS( typ , sfx , field ) \
struct io_##typ##___old_##sfx { struct filename*              field ; } __attribute__((preserve_access_index)) ;                                                               \
struct io_##typ##___v70_##sfx { struct delayed_filename___v70 field ; } __attribute__((preserve_access_index)) ;                                                               \
static __always_inline const char* io_get_path_##typ##_##sfx(struct io_##typ* req) {                                                                                           \
	if      (HAS_FIELD(io_##typ##___v70_##sfx,field.__incomplete_filename)) return BPF_CORE_READ( (struct io_##typ##___v70_##sfx*)req , field.__incomplete_filename , name ) ; \
	else if (HAS_FIELD(io_##typ##___old_##sfx,field                      )) return BPF_CORE_READ( (struct io_##typ##___old_##sfx*)req , field                       , name ) ; \
	else                                                                    return 0                                                                                         ; \
}

#define _IO_DO1( name , typ , file_field , kind_expr , active_flags_expr , inactive_flags_expr , dfd_expr , no_follow_expr , active_expr ) \
	MK_ACCESS( typ , name , file_field )                                                                                            \
	SEC( "fentry/io_"#name )                                                                                                        \
	int BPF_PROG( on_io_##name##_entry , struct io_kiocb* req_ ) {                                                                  \
		Task     * tv     = _capturing2()  ; if (!tv        ) return 0 ;                                                            \
		EbpfEvent* ev     = &tv->ev        ;                                                                                        \
		IoCtx    * io_ctx = get_io_ctx(tv) ; if (!io_ctx    ) return 0 ;                                                            \
		/**/                                 if (io_ctx->key) return 0 ;                                                            \
		ev->hdr.kind    = EBPF_NOP   ;                                                                                              \
		ev->hdr.syscall = SYS_##name ;                                                                                              \
		_reset_ev(tv) ;                /* ensure last_lnk_root_id info is reset on all io_uring commands, even if not tracked */    \
		/**/                                                                                                                        \
		struct io_##typ* req               = (struct io_##typ*)(req_+0)                                   ;                         \
		/**/             io_ctx->active    = active_expr                                                  ;                         \
		/**/             io_ctx->dfd1      = dfd_expr                                                     ;                         \
		/**/             io_ctx->no_follow = no_follow_expr                                               ;                         \
		const char*      path              = io_get_path_##typ##_##name(req)                              ;                         \
		int              n1                = bpf_probe_read_kernel_str( io_ctx->path1 , PATH_MAX , path ) ; if (n1<=0  ) return 0 ; \
		/**/             io_ctx->key       = ev->hdr.key                                                  ;                         \
		return 0 ;                                                                                                                  \
	}                                                                                                                               \
	SEC( "fexit/io_"#name )                                                                                                         \
	int BPF_PROG( on_io_##name##_exit , struct io_kiocb* req_ , uint issue_flags , int rc ) {                                       \
		struct task_struct* t            = bpf_get_current_task_btf() ;                                                             \
		Task              * tv           = _capturing_io(t,rc)        ; if (!tv                     ) return 0 ;                    \
		EbpfEvent         * ev           = &tv->ev                    ;                                                             \
		IoCtx             * io_ctx       = get_io_ctx(tv)             ; if (!io_ctx                 ) return 0 ;                    \
		/**/                                                            if (io_ctx->key!=ev->hdr.key) return 0 ;                    \
		EbpfEventKind       kind         = kind_expr                  ;                                                             \
		bool                expect_exist ;                                                                                          \
		if (!_capture_unsolved( t , tv , io_ctx->dfd1,io_ctx->path1 , false/*need_extern*/ )) return 0 ;                            \
		if (!(kind_expr)) {                                            /* open like syscalls */                                     \
			struct io_open* req   = (struct io_open*)(req_+0)         ;                                                             \
			int             flags = BPF_CORE_READ( req , how.flags )  ;                                                             \
			expect_exist = _process_open_flags( ev , flags ) ;                                                                      \
		} else {                                                                                                                    \
			expect_exist = kind==EBPF_READ ;                                                                                        \
			/**/                   ev->hdr.kind   = io_ctx->active ? kind_expr         : EBPF_READ           ;                      \
			/**/                   ev->hdr.flags |= io_ctx->active ? active_flags_expr : inactive_flags_expr ;                      \
			if (io_ctx->no_follow) ev->hdr.flags |= EBPF_F_NO_FOLLOW                                         ;                      \
		}                                                                                                                           \
		_emit( t , tv , rc , expect_exist ) ;                                                                                       \
		io_ctx->key = 0 ;                                                                                                           \
		return 0 ;                                                                                                                  \
	}
#define IO_DO_AT1( name , typ , file_field , kind_expr , active_flags_expr , inactive_flags_expr , dfd_field , no_follow_expr , active_expr ) \
	_IO_DO1( name , typ , file_field , kind_expr , active_flags_expr , inactive_flags_expr , BPF_CORE_READ(req,dfd_field) , no_follow_expr , active_expr )
#define IO_DO1( name , typ , file_field , kind_expr , active_flags_expr , inactive_flags_expr , no_follow_expr , active_expr ) \
	_IO_DO1( name , typ , file_field , kind_expr , active_flags_expr , inactive_flags_expr , AT_FDCWD , no_follow_expr , active_expr )

#define IO_DO2( name , typ , is_rename ) \
	MK_ACCESS( typ , old_##name , oldpath )                                                                                      \
	MK_ACCESS( typ , new_##name , newpath )                                                                                      \
	SEC( "fentry/io_"#name )                                                                                                     \
	int BPF_PROG( on_io_##name##_entry , struct io_kiocb* req_ ) {                                                               \
		Task     * tv     = _capturing2()  ; if (!tv        ) return 0 ;                                                         \
		EbpfEvent* ev     = &tv->ev        ;                                                                                     \
		IoCtx    * io_ctx = get_io_ctx(tv) ; if (!io_ctx    ) return 0 ;                                                         \
		/**/                                 if (io_ctx->key) return 0 ;                                                         \
		ev->hdr.kind    = EBPF_NOP   ;                                                                                           \
		ev->hdr.syscall = SYS_##name ;                                                                                           \
		_reset_ev(tv) ;                /* ensure last_lnk_root_id info is reset on all io_uring commands, even if not tracked */ \
		/**/                                                                                                                     \
		struct io_##typ* req           = (struct io_##typ*)(req_+0)                                    ;                         \
		/**/             io_ctx->flags = BPF_CORE_READ(req,flags  )                                    ;                         \
		/**/             io_ctx->dfd1  = BPF_CORE_READ(req,old_dfd)                                    ;                         \
		/**/             io_ctx->dfd2  = BPF_CORE_READ(req,new_dfd)                                    ;                         \
		const char*      path1         = io_get_path_##typ##_old_##name(req)                           ;                         \
		const char*      path2         = io_get_path_##typ##_new_##name(req)                           ;                         \
		int              n1            = bpf_probe_read_kernel_str( io_ctx->path1 , PATH_MAX , path1 ) ; if (n1<=0) return 0 ;   \
		/**/             n1            = bpf_probe_read_kernel_str( io_ctx->path2 , PATH_MAX , path2 ) ; if (n1<=0) return 0 ;   \
		/**/             io_ctx->key   = ev->hdr.key                                                   ;                         \
		return 0 ;                                                                                                               \
	}                                                                                                                            \
	SEC( "fexit/io_"#name )                                                                                                      \
	int BPF_PROG( on_io_##name##_exit , struct io_kiocb* req_ , uint issue_flags , int rc ) {                                    \
		struct task_struct* t      = bpf_get_current_task_btf() ;                                                                \
		Task              * tv     = _capturing_io(t,rc)        ; if (!tv                        ) return 0 ;                    \
		IoCtx             * io_ctx = get_io_ctx(tv)             ; if (!io_ctx                    ) return 0 ;                    \
		/**/                                                      if (io_ctx->key!=tv->ev.hdr.key) return 0 ;                    \
		_process_2_files(                                                                                                        \
			t , tv                                                                                                               \
		,	is_rename                                                                                                            \
		,	io_ctx->dfd1 , io_ctx->path1                                                                                         \
		,	io_ctx->dfd2 , io_ctx->path2                                                                                         \
		,	io_ctx->flags                                                                                                        \
		,	rc                                                                                                                   \
		) ;                                                                                                                      \
		io_ctx->key = 0 ;                                                                                                        \
		return 0 ;                                                                                                               \
	}

// io_openat calls io_openat2 on recent kernels (>=5.15), but protections on io_ctx->key make this double call harmless
// XXX : manage conditional presence of faccessat
//           name         typ     file_field  kind_expr    active_flags_expr inactive_flags_expr dfd_field  no_follow_expr                                 active_expr
//IO_DO_AT1( faccessat  , ???    , filename , EBPF_READ   , EBPF_F_DEP_ALL  , EBPF_F_DEP_STAT   , dfd     , false                                        , _access_is_read(BPF_CORE_READ(req,mod )) )
//IO_DO_AT1( faccessat2 , ???    , filename , EBPF_READ   , EBPF_F_DEP_ALL  , EBPF_F_DEP_STAT   , dfd     , BPF_CORE_READ(req,flags)&AT_SYMLINK_NOFOLLOW , _access_is_read(BPF_CORE_READ(req,mod )) )
IO_DO_AT1  ( openat     , open   , filename , 0           , 0               , 0                 , dfd     , true                                         , true                                     )
IO_DO_AT1  ( openat2    , open   , filename , 0           , 0               , 0                 , dfd     , true                                         , true                                     )
IO_DO_AT1  ( mkdirat    , mkdir  , filename , EBPF_READ   , 0               , 0                 , dfd     , true                                         , true                                     )
IO_DO_AT1  ( statx      , statx  , filename , EBPF_READ   , EBPF_F_DEP_ALL  , EBPF_F_DEP_STAT   , dfd     , BPF_CORE_READ(req,flags)&AT_SYMLINK_NOFOLLOW , _statx_is_read (BPF_CORE_READ(req,mask)) )
IO_DO_AT1  ( symlinkat  , link   , newpath  , EBPF_WRITE  , EBPF_F_DEP_STAT , 0                 , new_dfd , true                                         , true                                     )
IO_DO_AT1  ( unlinkat   , unlink , filename , EBPF_UNLINK , EBPF_F_DEP_STAT , 0                 , dfd     , true                                         , !(BPF_CORE_READ(req,flags)&AT_REMOVEDIR) )
IO_DO1     ( getxattr   , xattr  , filename , EBPF_READ   , EBPF_F_DEP_STAT , 0                 ,           true                                         , true                                     )
IO_DO1     ( setxattr   , xattr  , filename , EBPF_READ   , EBPF_F_DEP_STAT , 0                 ,           true                                         , true                                     )

//      name       typ    is_rename
IO_DO2( linkat   , link   , false )
IO_DO2( renameat , rename , true  )
