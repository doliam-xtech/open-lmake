// This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
// Copyright (c) 2023-2026 Doliam
// This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
// This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

// do not include "utils.hh" nor any other lmake .hh so as to keep ebpf daemon very simple to analyze

#include <limits.h>
#include <string.h>    // strerror
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/xattr.h>
#include <unistd.h>

#include <charconv>

#include "version.hh"

#include "ebpf_event.h"
#include "ebpf_client.hh"

using namespace std               ;
using namespace ::string_literals ;

namespace EbpfDaemon {

	static void _magic_req( EbpfMagicReq& req , ::string const& name={} ) {
		req.magic = EBPF_MAGIC_VAL ;                                                                             // compulsery for req to be recognized
		int rc = ::symlinkat( reinterpret_cast<const char*>(&req) , EBPF_MAGIC_FD , name.c_str() ) ; (void) rc ;
	}

	struct Fnv {                                                // easy, fast and good enough
		// cf https://en.wikipedia.org/wiki/Fowler%E2%80%93Noll%E2%80%93Vo_hash_function
		static constexpr uint64_t Offset = 0xcbf29ce484222325 ; // value for 32-bit checksum : 0x811c9dc5 ;
		static constexpr uint64_t Prime  = 0x00000100000001b3 ; // value for 32-bit checksum : 0x01000193 ;
		//
		Fnv() = default ;
		Fnv(::string const& s) { for( char c : s ) *this += c ; }
		//
		uint64_t operator+ (      ) const {                         return val   ; }
		Fnv&     operator+=(char x)       { val = (val^x) * Prime ; return *this ; }
		//
		uint64_t val = Offset ;
	} ;

	::string get_file_name(::string const& sfx) {
		::string res ; res += SockDir ; res += "/daemon-" ; res += ::to_string(Version::Ebpf) ; res += '.' ; res += sfx ;
		if (res.size()>=sizeof(sockaddr_un().sun_path)) throw "ebpf socket name too long"s ;
		return res ;
	}

	bool/*ok*/ RingBufBase::connect_to_daemon() {
		try {
			//
			// connect to daemon socket
			//
			::string      sn   = get_sock_name() ;
			::sockaddr_un addr = {}              ;
			if (sn.size()>=sizeof(addr.sun_path)) { errno=ENAMETOOLONG ; throw "bad socket path ("s+sn+") :" ; }
			addr.sun_family = AF_UNIX ;
			::strncpy( addr.sun_path , sn.c_str() , sizeof(addr.sun_path)-1 ) ;
			//
			_daemon_fd = ::socket( AF_UNIX , SOCK_STREAM|SOCK_CLOEXEC , 0/*protocol*/ ) ; if (_daemon_fd<0) throw "cannot create ebpf socket :"s ;
			//
			// a stuck daemon must not block the job forever while connecting (connect blocks when its backlog is full)
			int  flags        = ::fcntl  ( _daemon_fd , F_GETFL                    ) ; if (flags<0) throw "cannot get socket flags :"s        ;
			int  rc           = ::fcntl  ( _daemon_fd , F_SETFL , flags|O_NONBLOCK ) ; if (rc  !=0) throw "cannot set non-blocking socket :"s ;
			int  time_left_ms = Timeout*1000                                         ;
			for(;;) {
				rc = ::connect( _daemon_fd , reinterpret_cast<struct sockaddr*>(&addr) , sizeof(addr) ) ;
				if (rc!=0) {
					switch (errno) {
						case EAGAIN :
						#if EAGAIN!=EWOULDBLOCK
							case EWOULDBLOCK :
						#endif
							if (time_left_ms<100) { errno=ETIMEDOUT ; throw "cannot connect to ebpf daemon :"s ; } // socket is overloaded
							time_left_ms -= 100 ;
							::usleep(100'000) ;
							continue ;                                                                             // retry
						case ENOENT       :
						case ECONNREFUSED : return false/*ok*/                     ;                               // no daemon
						case EINPROGRESS  : break                                  ;
						default           : throw "cannot connect to ebpf daemon :"s ;
					}
					int ep_fd = ::epoll_create1(EPOLL_CLOEXEC) ; if (ep_fd<0) throw "cannot create epoll fd"s ;
					//
					::epoll_event ev { .events=EPOLLOUT , .data={ .fd=_daemon_fd } }                      ;
					/**/          rc = ::epoll_ctl ( ep_fd , EPOLL_CTL_ADD , _daemon_fd , &ev )           ; if (rc<0) { int e=errno ; ::close(ep_fd) ; errno=e ; throw "cannot arm epoll :"s ; }
					int           n  = ::epoll_wait( ep_fd , /*out*/&ev , 1/*maxevents*/ , time_left_ms ) ;
					{ int e=errno ; ::close(ep_fd) ; errno=e ; }
					if (n< 0)                     throw "epoll_wait failed :"s      ;
					if (n==0) { errno=ETIMEDOUT ; throw "connect to ebpf daemon :"s ; }
					int       so_err = 0                                                                   ;
					socklen_t len    = sizeof(so_err)                                                      ;
					/**/      rc     = ::getsockopt( _daemon_fd , SOL_SOCKET , SO_ERROR , &so_err , &len ) ; if (rc<0) throw "getsockopt(SO_ERROR) failed :"s ;
					if (so_err!=0) {
						if (so_err==ECONNREFUSED) return false/*ok*/                       ;                       // no daemon
						else                      throw "cannot connect to ebpf daemon :"s ;
					}
				}
				break ;
			}
			rc = ::fcntl( _daemon_fd , F_SETFL , flags ) ; if (rc!=0) throw "cannot restore socket flags :"s ;     // restore blocking mode for recvmsg() + SO_RCVTIMEO
			// a stuck daemon must not block the job forever while waiting for its reply
			{	::timeval to = { .tv_sec=Timeout , .tv_usec=0 } ;
				::setsockopt( _daemon_fd , SOL_SOCKET , SO_RCVTIMEO , &to , sizeof(to) ) ;
			}
			//
			// get info from daemon
			//
			::iovec  iov                           = { .iov_base=&reply , .iov_len=sizeof(reply)                                                                                            } ;
			char     cbuf[CMSG_SPACE(sizeof(int))] = {}                                                                                                                                       ;
			::msghdr msg                           = { .msg_name=nullptr , .msg_namelen=0 , .msg_iov=&iov , .msg_iovlen=1 , .msg_control=cbuf , .msg_controllen=sizeof(cbuf) , .msg_flags=0 } ;
			//
			ssize_t msg_len = ::recvmsg( _daemon_fd , &msg , MSG_CMSG_CLOEXEC ) ;
			if (msg_len!=ssize_t(sizeof(reply))) {
				if (msg_len< 0) throw "cannot read reply from ebpf daemon :"s ;
				if (msg_len==0) throw "no reply from ebpf daemon"s            ;
				if (msg_len> 0) throw "bad reply from ebpf daemon"s           ;
			}
			//
			for( cmsghdr* cm=CMSG_FIRSTHDR(&msg) ; cm ; cm=CMSG_NXTHDR(&msg,cm) )
				if ( cm->cmsg_level==SOL_SOCKET && cm->cmsg_type==SCM_RIGHTS ) {
					::memcpy( &_ring_buf_fd , CMSG_DATA(cm) , sizeof(int) ) ;
					break ;
				}
			if (_ring_buf_fd<0) throw "bad reply from ebpf daemon :"s ;
		} catch (::string const& e) {
			if (e.back()==':') throw e+' '+::strerror(errno) ;
			else               throw                         ;
		}
		return true/*ok*/ ;                                                                                        // connected
	}

	void RingBufBase::init() {
		if (_registered) return ;
		EbpfMagicReq req ;
		req.proc                  = EBPF_MAGIC_REGISTER ;
		req.register_.job_id      = reply.job_id        ;
		req.register_.cookie      = reply.cookie        ;
		req.register_.magic_flags = magic_flags         ;
		_magic_req(req) ;
		_registered = true ;
	}

	RingBufBase::~RingBufBase() {
		if (_ring_buf_fd>=0)   ::close(_ring_buf_fd) ;
		if (_daemon_fd  >=0)   ::close(_daemon_fd  ) ;
		for( int fd : _roots ) ::close(fd          ) ;
	}

	// /!\ this function must be malloc free as it may be called in preexec_func during a fork
	void RingBufBase::s_start_job() {
		EbpfMagicReq req ;
		req.proc = EBPF_MAGIC_JOB ;
		_magic_req(req) ;
	}

	void RingBufBase::s_finalize() {
		EbpfMagicReq req ;
		req.proc = EBPF_MAGIC_FINALIZE ;
		_magic_req(req) ;
	}

	::string RingBufBase::_s_mk_path(::string_view data) {
		::string path ;
		for (;;) {
			size_t pos = data.rfind('\0') ;
			path.append(data.substr(pos+1)) ;
			if (pos==::string::npos) break ;
			path.push_back('/') ;
			data = data.substr(0,pos) ;
		}
		return path ;
	}

	void RingBufBase::add_root( ::string const& root , EbpfRootId root_id , bool is_overlay ) {
		if (!root.empty()) {
			if (root[0]    !='/')   throw "cannot add relative root to ebpf autodep : "s+root ;
			if (root.back()=='/') { add_root( root.substr(0,root.size()-1) , root_id , is_overlay ) ; return ; }
		}
		int          fd  = ::open( root.empty()?"/":root.c_str() , O_DIRECTORY|O_PATH ) ; if (fd<0) throw "cannot open dir "s+root ;
		EbpfMagicReq req ;
		req.proc            = EBPF_MAGIC_ROOT ;
		req.root.root_id    = root_id         ;
		req.root.is_overlay = is_overlay      ;
		_roots.insert(fd) ;                     // keep open to maintain its dentry live in kernel
		req.root.fd = fd ;
		_magic_req( req , root ) ;
	}

}
