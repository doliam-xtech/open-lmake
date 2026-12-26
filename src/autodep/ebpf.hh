// This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
// Copyright (c) 2023-2026 Doliam
// This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
// This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

#pragma once

#include "ebpf_client.hh"

#include "disk.hh"
#include "real_path.hh"

struct Gather ;

struct AutodepEbpf {
	struct Consumer {
		struct RootInfo {
			::string   pfx      ;
			EbpfRootId view_idx = -1 ;
			FileLoc    loc      = {} ;
		} ;
		// cxtors & co
		void init(Gather&) ;
		// accesses
		// services
		void handle_event( EbpfDaemon::ThreadCtx const& , EbpfEventHdr const& , ::string const& file ) ;
		// data
		Gather*                     gather        = nullptr ;
		RealPath                    rp            ;
		::vector<::vector<FileLoc>> phys_locs     ; // indexed as ade.views_s
		::vector<RootInfo         > tracked_infos ; // indexed by root_id-EBPF_ROOT_ID_TRACKED
		::vector_s                  ext_pfxs      ; // indexed by root_id-EBPF_ROOT_ID_EXT     ; external dirs in case they are needed for dir move
	} ;
	static int/*rc*/ s_prepare_child(void*) ;       // must be called from child
	// cxtors & co
	AutodepEbpf() = default ;
	AutodepEbpf(Gather& g) { init(g) ; }
	void connect(       ) ;
	void init   (Gather&) ;
	bool operator+() const { return +ring_buf ; }
	// accesses
	Fd epoll_fd() const { return ring_buf.epoll_fd ; }
	// services
	void consume () { ring_buf.consume () ; }
	void finalize() { ring_buf.finalize() ; }
	// data
	EbpfDaemon::RingBuf<Consumer> ring_buf  ;
} ;

