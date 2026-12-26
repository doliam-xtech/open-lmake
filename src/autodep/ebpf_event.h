// This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
// Copyright (c) 2023-2026 Doliam
// This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
// This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

// protocol shared between the BPF program (src/autodep/ebpf.bpf.c), the root daemon (src/autodep/ebpf_daemon.cc) and the job side consumer (src/autodep/ebpf.cc)
// /!\ plain C, fixed width types only : it must compile both as BPF (clang) and as C++
//
// principle :
// - Whenver possible, everything the consumer needs is captured in the kernel at access time : resolved path, file info before the access, traversed symlinks
// - userland rarely looks at the disk nor at /proc to understand an access, so it may generally run late w.r.t. the job without consequences (process is stopped otherwise)
// - else (symlink seen while solving the path, unknown file state, overlay, renamed dir, failed exec) the event carries EBPF_F_STOP and the process doing the access is stopped
//   until the consumer has looked at the disk and has restarted it (cf. DISK in ebpf.cc), except io_uring workers which cannot be stopped (best effort)
// - while a syscall (or an io_uring operation) executes, hooks emit capture events
// - threads are identified by their id in the top-level namespace so as to correctly associate related events (2-file syscalls emit 2 events)
// - files that cannot be deps nor targets (not under the repo nor a source dir) are filtered out in the kernel

#ifndef EBPF_EVENT_H
#define EBPF_EVENT_H

#ifdef __cplusplus
	#include <errno.h>
	#include <fcntl.h>
	#include <limits.h>
	#include <linux/unistd.h>
	#include <signal.h>
	#include <stdint.h>
	#include <stdio.h>
	#include <sys/stat.h>
#endif

// START_OF_VERSIONING EBPF
typedef uint16_t EbpfJobId      ;
typedef uint16_t EbpfRootId     ;
typedef uint16_t EbpfFlags      ;
typedef uint8_t  EbpfMagicFlags ;
typedef struct {
	uint64_t val[2] ;
} EbpfHash ;
// END_OF_VERSIONING

// EBPF_RING_BUF_SZ : comfortable : events are generally small as paths are relative to roots and uninteresting accesses are filtered out in the kernel
// /!\ this memory is allocated in the kernel for each running job
#define EBPF_RING_BUF_SZ     (1<<20              ) // must be a power of 2 at least 4096
#define EBPF_RING_BUF_MARGIN (EBPF_RING_BUF_SZ>>2) // stop jobs when available room is below margin, restart them available data is below margin

#define EBPF_AT_FDCWD            -100
#define EBPF_AT_REMOVEDIR        0x200
#define EBPF_AT_SYMLINK_FOLLOW   0x400
#define EBPF_AT_SYMLINK_NOFOLLOW 0x100
#define EBPF_NAME_MAX            255
#define EBPF_O_ACCMODE           000000003
#define EBPF_O_CREAT             000000100
#define EBPF_O_EXCL              000000200
#define EBPF_O_PATH              010000000
#define EBPF_O_RDONLY            000000000
#define EBPF_O_TRUNC             000001000
#define EBPF_O_WRONLY            000000001
#if defined(__aarch64__) || defined(__arm__) || defined(TARGET_ARCH_aarch64) || defined(TARGET_ARCH_arm)
	#define EBPF_O_DIRECTORY 000040000
	#define EBPF_O_NOFOLLOW  000100000
#elif defined(__x86_64__) || defined(__i386__) || defined(TARGET_ARCH_x86_64) || defined(TARGET_ARCH_i386)
	#define EBPF_O_DIRECTORY 000200000
	#define EBPF_O_NOFOLLOW  000400000
#else
	#error "unsupported architecture"
#endif
#define EBPF_O_TMPFILE        (020000000|O_DIRECTORY)
#define EBPF_PATH_MAX         4096
#define EBPF_RENAME_EXCHANGE  0x2
#define EBPF_RENAME_NOREPLACE 0x1
#define EBPF_SIGCONT          18
#define EBPF_SIGKILL           9
#define EBPF_SIGSTOP          19
#define EBPF_STATX_MODE         0x2u
#define EBPF_STATX_SIZE       0x200u
#define EBPF_STATX_TYPE         0x1u
#define EBPF_S_IFDIR          0040000
#define EBPF_S_IFMT           0170000
#define EBPF_S_IFLNK          0120000
#define EBPF_S_IFREG          0100000
#define EBPF_S_IXALL          0000111
#define EBPF_X_OK             0000001    // access syscall family
#define EBPF_X32_SYSCALL_BIT  0x40000000 // syscall is done with the x32 ABI

#ifdef __cplusplus
	static_assert( EBPF_AT_FDCWD            == AT_FDCWD            ) ;
	static_assert( EBPF_AT_REMOVEDIR        == AT_REMOVEDIR        ) ;
	static_assert( EBPF_AT_SYMLINK_FOLLOW   == AT_SYMLINK_FOLLOW   ) ;
	static_assert( EBPF_AT_SYMLINK_NOFOLLOW == AT_SYMLINK_NOFOLLOW ) ;
	static_assert( EBPF_NAME_MAX            == NAME_MAX            ) ;
	static_assert( EBPF_O_ACCMODE           == O_ACCMODE           ) ;
	static_assert( EBPF_O_CREAT             == O_CREAT             ) ;
	static_assert( EBPF_O_DIRECTORY         == O_DIRECTORY         ) ;
	static_assert( EBPF_O_EXCL              == O_EXCL              ) ;
	static_assert( EBPF_O_NOFOLLOW          == O_NOFOLLOW          ) ;
	static_assert( EBPF_O_PATH              == O_PATH              ) ;
	static_assert( EBPF_O_RDONLY            == O_RDONLY            ) ;
	#ifdef O_TMPFILE
		static_assert( EBPF_O_TMPFILE == O_TMPFILE ) ;
	#endif
	static_assert( EBPF_O_TRUNC  == O_TRUNC  ) ;
	static_assert( EBPF_O_WRONLY == O_WRONLY ) ;
	static_assert( EBPF_PATH_MAX == PATH_MAX ) ;
	#ifdef RENAME_EXCHANGE
		static_assert( EBPF_RENAME_EXCHANGE == RENAME_EXCHANGE ) ;
	#endif
	#ifdef RENAME_NOREPLACE
		static_assert( EBPF_RENAME_NOREPLACE == RENAME_NOREPLACE ) ;
	#endif
	static_assert( EBPF_SIGCONT == SIGCONT ) ;
	static_assert( EBPF_SIGKILL == SIGKILL ) ;
	static_assert( EBPF_SIGSTOP == SIGSTOP ) ;
	#if defined(STATX_MODE) && defined(STATX_SIZE) && defined(STAX_TYPE)
		static_assert( EBPF_STATX_MODE == STATX_MODE ) ;
		static_assert( EBPF_STATX_SIZE == STATX_SIZE ) ;
		static_assert( EBPF_STATX_TYPE == STATX_TYPE ) ;
	#endif
	static_assert( EBPF_S_IFDIR         == S_IFDIR                   ) ;
	static_assert( EBPF_S_IFMT          == S_IFMT                    ) ;
	static_assert( EBPF_S_IFLNK         == S_IFLNK                   ) ;
	static_assert( EBPF_S_IFREG         == S_IFREG                   ) ;
	static_assert( EBPF_S_IXALL         == (S_IXUSR|S_IXGRP|S_IXOTH) ) ;
	static_assert( EBPF_X_OK            == X_OK                      ) ;
	#ifdef __X32_SYSCALL_BIT                                             // only for x86
		static_assert( EBPF_X32_SYSCALL_BIT == __X32_SYSCALL_BIT ) ;
	#endif
#else
	#define RING_BUF_SZ     EBPF_RING_BUF_SZ
	#define RING_BUF_MARGIN EBPF_RING_BUF_MARGIN
	//
	#define AT_FDCWD            EBPF_AT_FDCWD
	#define AT_REMOVEDIR        EBPF_AT_REMOVEDIR
	#define AT_SYMLINK_FOLLOW   EBPF_AT_SYMLINK_FOLLOW
	#define AT_SYMLINK_NOFOLLOW EBPF_AT_SYMLINK_NOFOLLOW
	#define NAME_MAX            EBPF_NAME_MAX
	#define O_ACCMODE           EBPF_O_ACCMODE
	#define O_CREAT             EBPF_O_CREAT
	#define O_DIRECTORY         EBPF_O_DIRECTORY
	#define O_EXCL              EBPF_O_EXCL
	#define O_NOFOLLOW          EBPF_O_NOFOLLOW
	#define O_PATH              EBPF_O_PATH
	#define O_RDONLY            EBPF_O_RDONLY
	#define O_TMPFILE           EBPF_O_TMPFILE
	#define O_TRUNC             EBPF_O_TRUNC
	#define O_WRONLY            EBPF_O_WRONLY
	#define PATH_MAX            EBPF_PATH_MAX
	#define RENAME_EXCHANGE     EBPF_RENAME_EXCHANGE
	#define RENAME_NOREPLACE    EBPF_RENAME_NOREPLACE
	#define SIGCONT             EBPF_SIGCONT
	#define SIGKILL             EBPF_SIGKILL
	#define SIGSTOP             EBPF_SIGSTOP
	#define STATX_MODE          EBPF_STATX_MODE
	#define STATX_SIZE          EBPF_STATX_SIZE
	#define STATX_TYPE          EBPF_STATX_TYPE
	#define S_IFDIR             EBPF_S_IFDIR
	#define S_IFMT              EBPF_S_IFMT
	#define S_IFLNK             EBPF_S_IFLNK
	#define S_IFREG             EBPF_S_IFREG
	#define S_IXALL             EBPF_S_IXALL
	#define X_OK                EBPF_X_OK
	#define X32_SYSCALL_BIT     EBPF_X32_SYSCALL_BIT
#endif

typedef uint32_t EbpfScEntry ;
#define EBPF_SCE_NO_ARG 7u
#define EBPF_SCE( kind , dfd1 , path1 , dfd2 , path2 , mod , flags , mask , nf ) ( \
	( (EbpfScEntry)((EBPF_SC_##kind)&0xf) <<  0 ) \
|	( (EbpfScEntry)((dfd1          )&0x7) <<  4 ) \
|	( (EbpfScEntry)((path1         )&0x7) <<  7 ) \
|	( (EbpfScEntry)((dfd2          )&0x7) << 10 ) \
|	( (EbpfScEntry)((path2         )&0x7) << 13 ) \
|	( (EbpfScEntry)((mod           )&0x7) << 16 ) \
|	( (EbpfScEntry)((flags         )&0x7) << 19 ) \
|	( (EbpfScEntry)((mask          )&0x7) << 22 ) \
|	( (EbpfScEntry)((nf            )&0x3) << 25 ) \
|	( (EbpfScEntry)1                      << 27 ) \
)
//
#define EBPF_SCE_KIND( d) ((uint8_t)( ((d)>> 0) & 0xf ))
#define EBPF_SCE_DFD1( d) ((uint8_t)( ((d)>> 4) & 0x7 )) // 1st dir fd arg (none means AT_FDCWD)
#define EBPF_SCE_PATH1(d) ((uint8_t)( ((d)>> 7) & 0x7 )) // 1st path   arg
#define EBPF_SCE_DFD2( d) ((uint8_t)( ((d)>>10) & 0x7 )) // 2nd dir fd arg (none means AT_FDCWD)
#define EBPF_SCE_PATH2(d) ((uint8_t)( ((d)>>13) & 0x7 )) // 2nd path   arg
#define EBPF_SCE_MOD(  d) ((uint8_t)( ((d)>>16) & 0x7 )) // mode       arg
#define EBPF_SCE_FLAGS(d) ((uint8_t)( ((d)>>19) & 0x7 )) // flags      arg
#define EBPF_SCE_MASK( d) ((uint8_t)( ((d)>>22) & 0x7 )) // mask       arg
#define EBPF_SCE_NF(   d) ((uint8_t)( ((d)>>25) & 0x3 )) // no_follow

#define EBPF_SC_MAY_NO_FOLLOW 2 // no_follow if   flags&AT_SYMLINK_NOFOLLOW
#define EBPF_SC_MAY_FOLLOW    3 // no_follow if !(flags&AT_SYMLINK_FOLLOW  )

enum EbpfSyscallKind {
	EBPF_SC_NONE = 0
	// 1 file
,	EBPF_SC_CREAT
,	EBPF_SC_EXEC
,	EBPF_SC_FORBIDDEN
,	EBPF_SC_MKNOD
,	EBPF_SC_OPEN
,	EBPF_SC_OPEN2
,	EBPF_SC_PATH                   // just analyze PATH, no access to file
,	EBPF_SC_READDIR
,	EBPF_SC_READLINK
,	EBPF_SC_STAT
,	EBPF_SC_UNLINK
,	EBPF_SC_UPDATE
	// 2 files
,	EBPF_SC_LINK                   // hard link
,	EBPF_SC_RENAME
	// aliases
,	EBPF_SC_HAS_DST = EBPF_SC_LINK // >=EBPF_SC_HAS_DST means syscall manages a source and a dest (previously sent with EBPF_DST)
} ;

// START_OF_VERSIONING EBPF
#define EBPF_MAGIC_FD -200
// END_OF_VERSIONING

#ifdef __cplusplus
	static_assert( EBPF_MAGIC_FD<-1 && EBPF_MAGIC_FD!=AT_FDCWD ) ; // check MAGIC_FD can be distingued with no ambiguity
#endif

// START_OF_VERSIONING EBPF
typedef enum {
	EBPF_MAGIC_REGISTER // from tracer : register as job tracer
,	EBPF_MAGIC_FINALIZE // from tracer : finalize job
,	EBPF_MAGIC_ROOT     // from tracer : add a root dir to job
,	EBPF_MAGIC_JOB      // from tracee : identify top level job thread
,	EBPF_MAGIC_DISABLE  // from tracee : temporarily disable tracking
,	EBPF_MAGIC_ENABLE   // from tracee : re-enable tracking
} EbpfMagicProc ;
// END_OF_VERSIONING

// START_OF_VERSIONING EBPF
typedef enum {
	EBPF_ROOT_ID_NONE                                    // no root_id has been seen yet
,	EBPF_ROOT_ID_NO_ACCESS                               // file is actually not accessed
,	EBPF_ROOT_ID_UNKNOWN                                 // root_id cannot be determined
,	EBPF_ROOT_ID_LOST                                    // an unknown mount point assumed to be extern
,	EBPF_ROOT_ID_ABS
,	EBPF_ROOT_ID_TRACKED                                 // if >=TRACKED and <EXT, a tracked dir
,	EBPF_ROOT_ID_EXT       = 1<<(sizeof(EbpfRootId)*8-1) // if >=EXT             , an untracked dir
	// aliases
,	EBPF_ROOT_ID_REPORT = EBPF_ROOT_ID_ABS               // may report if >=REPORT
} EbpfRootIdSpecial ;
// END_OF_VERSIONING

// START_OF_VERSIONING EBPF
typedef enum {
	EBPF_MAGIC_F_READDIR_OK   = 1<<0
,	EBPF_MAGIC_F_FORBIDDEN_OK = 1<<1
} EbpfMagicFlag ;
typedef struct {
	EbpfJobId      job_id      ;
	EbpfHash       cookie      ;             // ensure register comes from process connected to daemon
	EbpfMagicFlags magic_flags ;
} EbpfMagicReqRegister ;
typedef struct {
	int        fd         ;                  // must be maintained open in userland for the whole job to ensure dentry persistence
	EbpfRootId root_id    ;
	bool       is_overlay ;
} EbpfMagicReqRoot ;
typedef struct {
	uint64_t magic ;                         // must contain EBPF_MAGIC_VAL for this request to be recognized
	uint8_t  proc  ;                         // enum : EbpfMagicProc
	union {
		EbpfMagicReqRegister register_ ;     // if proc=EBPF_MAGIC_REGISTER
		EbpfMagicReqRoot     root      ;     // if proc=EBPF_MAGIC_ROOT
	} ;
} EbpfMagicReq ;
#define EBPF_MAGIC_VAL 0x8dd43d14b87366f0ULL // any random number
// END_OF_VERSIONING

// START_OF_VERSIONING EBPF
typedef enum {
	EBPF_NONE                  // 0 : may be used to stop
	// process tracking
,	EBPF_JOB_START             // job has exited
,	EBPF_THREAD_START          // a thread has been created
,	EBPF_THREAD_END            // a thread has exited
,	EBPF_OVERFLOW              // report if ring buf has overflowed
,	EBPF_PANIC                 // an error occurred, reason is in data
	// misc
,	EBPF_PATH_RES              // a symlink traversed during path resolution
,	EBPF_DST                   // dest of 2-files accesses
	// 1-file accesses
,	EBPF_EXEC
,	EBPF_EXEC_READ             // read performed during exec (transformed into EBPF_READ when reported)
,	EBPF_READ
,	EBPF_READDIR
,	EBPF_UNLINK                // may also read
,	EBPF_WRITE                 // .
	// 2-files accesses
,	EBPF_LINK                  // hard link
,	EBPF_RENAME
,	EBPF_EXCHANGE
	// aliases
,	EBPF_HAS_DATA = EBPF_PANIC // < EBPF_HAS_DATA means event has only hdr
,	EBPF_SYSCALL  = EBPF_EXEC  // >=EBPF_SYSCALL  means a syscall or io_uring request has been executed
,	EBPF_2        = EBPF_LINK  // >=EBPF_2        means a syscall or io_uring request has 2 files
} EbpfEventKind ;
// END_OF_VERSIONING

// START_OF_VERSIONING EBPF
typedef enum {
	EBPF_FILE_UNKNOWN // file is not resolved
,	EBPF_FILE_NO_FILE // file is not regular nor sym link
,	EBPF_FILE_EXIST   // file is     regular or  sym link
,	EBPF_FILE_DIR     // file is a dir (only for rename)
,	EBPF_FILE_LNK     // file is a sym link
,	EBPF_FILE_REG     // file is a regular, not executable
,	EBPF_FILE_EXE     // file is regular, executable
} EbpfFileKind ;
// END_OF_VERSIONING

// START_OF_VERSIONING EBPF
typedef enum {
	EBPF_F_STOP      = 1<<0                                             // thread was stopped and must be continued by userland after analysis
	// only for accesses
,	EBPF_F_CANON     = 1<<1                                             // file is canonic
,	EBPF_F_CREAT     = 1<<2                                             // file has been created (possibly in upper only in case of overlay)
,	EBPF_F_DEP_LNK   = 1<<3                                             // access dep as readlink
,	EBPF_F_DEP_REG   = 1<<4                                             // access dep as open
,	EBPF_F_DEP_STAT  = 1<<5                                             // sense dep existence
,	EBPF_F_NO_FOLLOW = 1<<6                                             // only for EBPF_FILE_UNKNOWN, trailing symlink is not followed
,	EBPF_F_OK        = 1<<7
,	EBPF_F_SEEN_LNK  = 1<<8                                             // a symlink has been followed during path resolution
	// aliases
,	EBPF_F_DEP_ALL      = EBPF_F_DEP_LNK|EBPF_F_DEP_REG|EBPF_F_DEP_STAT // access all aspects of dep, such as with stat
,	EBPF_F_SYSCALL_WIDE = EBPF_F_STOP   |EBPF_F_OK     |EBPF_F_SEEN_LNK
} EbpfFlag ;
// END_OF_VERSIONING

// START_OF_VERSIONING EBPF
typedef struct {
	pid_t job    ;                           // thread id in the top-tevel namespace of the tracer, only used to prevent leak between jobs
	pid_t thread ;                           // thread id in the top-level namespace of the current thread
} EbpfEventHdrKey ;
typedef struct {
	pid_t pid    ;                           // in current namespace
	bool  kernel ;                           // true if it is a kernel thread
} EbpfEventHdrStart ;
typedef struct {
	uint64_t stamp_ns ;
	uint64_t size     ;                      // file size
	uint64_t mtime_ns ;                      // st_mtime*10^9+st_mtime_ns before access
} EbpfEventHdrAccess ;
typedef struct {
	EbpfEventHdrKey key        ;
	uint16_t        syscall    ;             // syscall number (15 bits is more than enough, msb means 32-bit), should be in access but layout would be less efficient
	EbpfRootId      root_id    ;
	uint16_t        file_start ;             // index at which to start reading data
	EbpfFlags       flags      ;
	uint8_t         kind       ;             // enum : EbpfKind
	uint8_t         file_kind  ;             // enum : EbpfFileKind
	union {
		EbpfEventHdrStart  start    ;        // if kind==EBPF_START*
		EbpfEventHdrAccess access   ;        // if kind>=EBPF_ACCESS
		bool               overflow ;        // if kind==EBPF_OVERFLOW
	} ;
} EbpfEventHdr ;
typedef struct {
	EbpfEventHdr hdr                       ;
	char         data[PATH_MAX+NAME_MAX+1] ; // we must take some margin to please verifier when assembling components
} EbpfEvent ;
// END_OF_VERSIONING

static inline bool _open_dir      (int flags) { return  (flags&O_DIRECTORY) ||    (flags&O_TMPFILE)                                  ; }
static inline bool _open_no_follow(int flags) { return  (flags&O_NOFOLLOW ) || (  (flags&O_CREAT  ) && (flags&O_EXCL)              ) ; }
static inline bool _open_do_stat  (int flags) { return  (flags&O_PATH     ) || ( !(flags&O_CREAT  ) || (flags&O_EXCL)              ) ; } // sensitive to existence
static inline bool _open_do_read  (int flags) { return !(flags&O_PATH     ) &&   !(flags&O_TRUNC  )                                  ; } // even if we cant read, file may depend on previous content
static inline bool _open_do_write (int flags) { return !(flags&O_PATH     ) && (  (flags&O_TRUNC  ) || (flags&O_ACCMODE)!=O_RDONLY ) ; }

typedef struct {
	EbpfHash       hash        ; // intialized to a random value at start of job by daemon
	struct dentry* dentry      ; // dentry of / for the job
	EbpfMagicFlags magic_flags ;
	uint32_t       euid        ; // creds of tracer to detect privilege changes
	uint32_t       egid        ; // .
	int            ns_lvl      ; // namespace level of tracer to retrieve pid
	bool           has_overlay ; // true if there are some overlays
	bool           finalizing  ; // true if job is being finalized
	bool           root_err    ; // true if an error occurred while inserting roots in root_tab
	volatile bool  overflow    ; // true if ring buffer overflowed
} EbpfJobInfo ;

#endif
