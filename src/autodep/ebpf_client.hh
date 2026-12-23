// This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
// Copyright (c) 2023-2026 Doliam
// This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
// This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

// do not include "utils.hh" nor any other lmake .hh so as to keep ebpf daemon very simple to analyze

#pragma once

#include <bpf/libbpf.h>
#include <signal.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <stdio.h>

#include <cstdint>

#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "ebpf_event.h"

namespace EbpfDaemon {

	static constexpr int  NTrials   = 3                 ; // number of times to try to launch daemon before giving up
	static constexpr char SockDir[] = "/run/open-lmake" ;

	/**/   std::string get_file_name(std::string const& sfx) ;
	inline std::string get_sock_name(                      ) { return get_file_name("sock") ; }

	struct Reply {
		EbpfJobId job_id    = 0  ;
		uint64_t  cookie[2] = {} ;
	} ;

	struct RingBufBase {
		static void s_start_job() ;                                                                                              // called by top level job thread
		static void s_finalize () ;                                                                                              // called by tracer
		// statics
		std::string s_mk_path(std::string_view) ;
	public :
		// cxtors & co
		RingBufBase(                  ) = default ;
		RingBufBase(RingBufBase const&) = delete  ;                                                                              // not copyable (move may be implemented by taking care of fd's)
		RingBufBase( Reply r , int rbfd , EbpfMagicFlags mfs=0 ) : reply{r} , magic_flags{mfs} , _ring_buf_fd{rbfd} { init() ; }
		~RingBufBase() ;
		void init() ;
		bool operator+() const { return _ring_buf_fd>=0 ; }
		bool operator!() const { return !+*this         ; }
		// services
		bool/*ok*/ connect_to_daemon(                                                     ) ;
		void       add_root         ( EbpfRootInfo , std::string const& , bool add_uphill ) ;                                    // called from tracer
		// data
		Reply          reply       ;
		EbpfMagicFlags magic_flags = 0 ;
	protected :
		int _ring_buf_fd = -1 ;
	private :
		int                     _daemon_fd  = -1    ;
		bool                    _registered = false ;
		std::unordered_set<int> _roots      ;
	} ;

	struct ThreadCtx {
		EbpfEventHdrStart start    = {} ;
		EbpfEventHdr      dst_hdr  = {} ;
		std::string       dst_path = {} ;
	} ;

	template<class Consumer> struct RingBuf : RingBufBase {
	private :
		static int _s_handle_event( void* ctx , void* data , size_t sz ) {
			RingBuf& ring_buf = *static_cast<RingBuf*>(ctx) ;
			try                          { ring_buf._handle_event(data,sz) ; return 0 ; }                            // ebpf ring buffer must not see the exception
			catch (std::string const& e) { ring_buf._msg = e ;               return 1 ; }                            // so it is saved in a variable in rethrown outside consume loop
		}
		// cxtors & co
	public :
		RingBuf(              ) = default ;
		RingBuf(RingBuf const&) = delete  ;                                                                          // not copyable nor movable (this is recorded inside _ring_buf as its ctx)
		RingBuf( Reply r , int rbfd , EbpfMagicFlags mfs=0 ) : RingBufBase{r,rbfd,mfs} { init() ; }
		~RingBuf() {
			if (epoll_fd!=-1) ::close            (epoll_fd ) ;
			if (_ring_buf   ) ::ring_buffer__free(_ring_buf) ;
		}
		void init() {
			using namespace std::string_literals ;
			RingBufBase::init() ;
			_ring_buf = ::ring_buffer__new( _ring_buf_fd , _s_handle_event , this , nullptr/*opts*/ ) ; if (!_ring_buf) throw "cannot open ebpf ring buffer"s ;
			epoll_fd  = ::ring_buffer__epoll_fd(_ring_buf)                                            ;
		}
		// services
		void consume() {                                                                                             // consume available events
			_msg = {} ;
			::ring_buffer__consume(_ring_buf) ;
			if (!_msg.empty()) throw _msg ;
		}
		void kill_surviving() {
			for( auto const& [_,ctx] : _ctxs ) if (ctx.start.pid>1/*defensive*/) ::kill( ctx.start.pid , SIGKILL ) ; // kill surviving processes that did no syscalls for a while
		}
		void finalize() {
			using namespace std::string_literals ;
			consume       () ;                                                                                       // ensure no ring buffer overflow to report ring buffer overflow
			s_finalize    () ;                                                                                       // report if overflow occured and block activity
			kill_surviving() ;
			consume       () ;                                                                                       // flush
			if (!no_overflow) throw "ebpf missing overflow info"s ;                                                  // ensure overflow was reported
		}
	private :
		void _handle_event( void* data , size_t sz ) {
			using namespace std::string_literals ;
			if (sz<sizeof(EbpfEventHdr)) throw "event too short"s ;
			//
			EbpfEventHdr const& hdr = *static_cast<EbpfEventHdr const*>(data) ;
			ThreadCtx*          ctx = nullptr                                 ;
			//
			if      (hdr.kind==EBPF_JOB_START) _job = hdr.key.job ;
			else if (hdr.key.job!=_job       ) return ;                                                                        // dangling event, not for us
			switch (hdr.kind) {
				case EBPF_JOB_START    :
				case EBPF_THREAD_START : if ( !_ctxs.insert({ hdr.key.thread , {hdr.start} }).second ) throw "double thread start"s         ;                      return ;
				case EBPF_THREAD_END   : if ( !_ctxs.erase (  hdr.key.thread                )        ) throw "double thread end"s           ;                      return ;
				case EBPF_OVERFLOW     : if ( hdr.overflow                                           ) throw "ebpf ring buffer overflowed"s ; no_overflow = true ; return ;
				default                : ;
			}
			try { ctx = &_ctxs.at(hdr.key.thread) ; } catch (...) { throw "no thread start"s ; }
			//
			if (hdr.kind>=EBPF_HAS_DATA) {
				std::string path = s_mk_path({ static_cast<const char*>(data)+sizeof(EbpfEventHdr) , sz-sizeof(EbpfEventHdr) }) ;
				switch (hdr.kind) {
					case EBPF_PANIC : throw path ;
					case EBPF_DST :
						ctx->dst_hdr  =           hdr   ;
						ctx->dst_path = std::move(path) ;
					break ;
					default :
						if (hdr.kind>=EBPF_2) {
							ctx->dst_hdr.kind             = hdr.kind                      ;
							ctx->dst_hdr.flags           |= hdr.flags&EBPF_F_SYSCALL_WIDE ;
							ctx->dst_hdr.access.stamp_ns  = hdr.access.stamp_ns           ;
						}
						consumer.handle_event( *ctx , hdr , path ) ;
						ctx->dst_hdr.kind = EBPF_NONE ;
				}
			}
			if (hdr.flags&EBPF_F_STOP) _to_wake_up.insert(ctx->start.tid) ;
			if ( !_to_wake_up.empty() && ring__avail_data_size(ring_buffer__ring(_ring_buf,0/*idx*/))<EBPF_RING_BUF_MARGIN ) { // restart stopped processes when queue level is low enough
				for( pid_t pid : _to_wake_up ) if (pid>1/*defensive*/) ::kill( pid , SIGCONT ) ;
				_to_wake_up = {} ;
			}
		}
		// data
	public :
		int      epoll_fd    = -1    ;
		Consumer consumer    ;
		bool     no_overflow = false ;
	private :
		::ring_buffer*                      _ring_buf   = nullptr ;
		std::unordered_map<pid_t,ThreadCtx> _ctxs       ;                                                                      // context of currently handled syscall
		std::unordered_set<pid_t>           _to_wake_up ;                                                                      // pids to wake up when ring_buffer has enough room
		std::string                         _msg        ;
		pid_t                               _job        = 0       ;
	} ;

}
