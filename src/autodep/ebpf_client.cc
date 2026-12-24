// This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
// Copyright (c) 2023-2026 Doliam
// This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
// This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

// do not include "utils.hh" nor any other lmake .hh so as to keep ebpf daemon very simple to analyze

#include <limits.h>
#include <string.h>     // strerror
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
		//
		// connect to daemon socket
		//
		::string      sn   = get_sock_name() ;
		::sockaddr_un addr = {}              ; addr.sun_family=AF_UNIX ; ::strncpy(addr.sun_path,sn.c_str(),sizeof(addr.sun_path)-1) ;
		//
		/**/ _daemon_fd = ::socket( AF_UNIX , SOCK_STREAM|SOCK_CLOEXEC , 0/*protocol*/ )                     ; if (_daemon_fd<0) throw "cannot create ebpf socket"s ;
		int  rc         = ::connect( _daemon_fd , reinterpret_cast<struct sockaddr*>(&addr) , sizeof(addr) ) ; if (rc!=0       ) return false/*ok*/ ;                 // no daemon
		//
		// a stuck daemon must not block the job forever
		{	::timeval to = { .tv_sec=60 , .tv_usec=0 } ;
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
			if (msg_len< 0) throw "cannot read reply from ebpf daemon : "s+::strerror(errno) ;
			if (msg_len==0) throw "no reply from ebpf daemon"s                               ;
			if (msg_len> 0) throw "bad reply from ebpf daemon"s                              ;
		}
		//
		for( cmsghdr* cm=CMSG_FIRSTHDR(&msg) ; cm ; cm=CMSG_NXTHDR(&msg,cm) )
			if ( cm->cmsg_level==SOL_SOCKET && cm->cmsg_type==SCM_RIGHTS ) {
				::memcpy( &_ring_buf_fd , CMSG_DATA(cm) , sizeof(int) ) ;
				break ;
			}
		if (_ring_buf_fd<0) throw "bad reply from ebpf daemon"s ;
		return true/*ok*/ ;                                                                                                                                           // connected
	}

	void RingBufBase::init() {
		if (_registered) return ;
		EbpfMagicReq req ;
		req.proc                  = EBPF_MAGIC_REGISTER ;
		req.register_.job_id      = reply.job_id        ;
		req.register_.cookie[0]   = reply.cookie[0]     ;
		req.register_.cookie[1]   = reply.cookie[1]     ;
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

	::string RingBufBase::s_mk_path(::string_view data) {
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

	void RingBufBase::add_root( EbpfRootInfo root_info , ::string const& root , bool add_uphill ) {
		if (!root.empty()) {
			if (root[0]    !='/') throw "cannot add relative root to ebpf autodep"s+root ;
			if (root.back()=='/') return add_root( root_info , root.substr(0,root.size()-1) , add_uphill ) ;
		}
		EbpfMagicReq req ;
		req.proc           = EBPF_MAGIC_ROOT ;
		req.root.root_info = root_info       ;
		for( ::string d=root ;; d=d.substr(0,d.rfind('/')) ) {                                                        // super-dir of root dirs must be registered as well
			int fd = ::open( d.empty()?"/":d.c_str() , O_DIRECTORY|O_PATH ) ; if (fd<0) throw "cannot open dir "s+d ;
			_roots.insert(fd) ;                                                                                       // keep open to maintain its dentry live in kernel
			req.root.fd = fd ;
			_magic_req( req , d ) ;
			if (!add_uphill) break ;
			if (d.empty()  ) break ;
			req.root.root_info = { .root_id=EBPF_ROOT_ID_SUPER , .is_overlay=false , .has_sub=true } ;
		}
	}

}
