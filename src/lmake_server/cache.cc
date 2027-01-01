// This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
// Copyright (c) 2023-2026 Doliam
// This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
// This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

#include "core.hh" // /!\ must be first to include Python.h first

#include "serialize.hh"

#include "cache/rpc_cache.hh"

using namespace Disk   ;
using namespace Engine ;

namespace Cache {

	::vector<CacheServerSide> CacheServerSide::s_tab ;

	void CacheServerSide::s_config( ::vmap_s<::vmap_ss> const& caches ) {
		Trace trace(CacheChnl,"Cache::s_config",caches.size()) ;
		for( auto const& [k,cache] : caches )
			try {
				trace(k,cache) ;
				s_tab.emplace_back(CacheServerSide(cache)) ;
			} catch (::string const& e) {
				trace("no_config",e) ;
				Fd::Stderr.write(cat("ignore cache ",k," (cannot configure) : ",e,add_nl)) ;
				s_tab.emplace_back() ;
			}
	}

	CacheServerSide::CacheServerSide(::vmap_ss const& dct) {
		Trace trace(CacheChnl,"Cache::Cache",dct.size()) ;
		for( auto const& [key,val] : dct ) {
			try {
				switch (key[0]) {
					case 'd' : if (key=="dir"     ) { dir_s    = with_slash(val) ; continue ; } break ; // dir is necessary to access cache
					case 'r' : if (key=="repo_key") { repo_key =            val  ; continue ; } break ; // cannot be shared as it identifies repo
				DN}
			} catch (::string const& e) {
				trace("bad_val",key,val) ;
				throw cat("wrong value for entry ",key," : ",val) ;
			}
			trace("bad_key",key) ;
			throw cat("wrong key (",key,") in lmake.config.caches") ;
		}
		throw_unless(       +dir_s  , "dir must be specified for cache" ) ;
		throw_unless( is_abs(dir_s) , "dir must be absolute for cache"  ) ;
		::vector_s cmd_line = { *g_lmake_root_s+"bin/lcache_server" , "-d"/*no_daemon*/ } ;
		try                           { _fd = connect_to_server( true/*try_old*/ , CacheMagic , ::move(cmd_line) , Version::Cache , dir_s , CacheChnl ).first ; }
		catch (::pair_s<Rc> const& e) { throw e.first ;                                                                                                         }
		service = _fd.service()                                 ; service.addr = 0 ;                    // service.addr will be filled in from job replies after they have connected to cache
		_dir_fd = AcFd( dir_s , {.flags=O_RDONLY|O_DIRECTORY} ) ;
		//
		OMsgBuf( CacheRpcReq{ .proc=CacheRpcProc::Config , .repo_key=repo_key } ).send(_fd) ;
		auto reply = _imsg.receive<CacheRpcReply>( _fd , Maybe/*once*/ , {}/*key*/ ) ; throw_unless( reply.proc==CacheRpcProc::Config , "cache did not start" ) ;
		max_rate          =        reply.config.max_rate        ;
		conn_id           =        reply.conn_id                ;
		fqdn              = ::move(reply.fqdn            )      ;
		file_sync         =        reply.config.file_sync       ;
		umask             =        reply.config.umask           ;
		_server_file_sync = auto_file_sync( file_sync , dir_s ) ;
		trace("done",max_rate,conn_id,fqdn,file_sync,umask,_server_file_sync) ;
	}

	::vmap_ss CacheServerSide::descr() const {
		return {
			{ "dir_s"       , dir_s                         }
		,	{ "file_sync"   , snake_str(file_sync)          }
		,	{ "max_rate"    , to_string_with_unit(max_rate) }
		,	{ "umask"       , mod_to_str(umask)             }
		,	{ "repo_key"    , repo_key                      }
		,	{ "service"     , service.str()                 }
		} ;
	}

	CacheServerSide::DownloadDigest CacheServerSide::_lookup( Job job , ::vmap<Node,DepDigest> const& repo_deps , Crc cmd_crc ) {
		Trace trace(CacheChnl,"_lookup",job,cmd_crc) ;
		bool                              is_cur     = cmd_crc==job->rule()->crc->cmd ; // else look for a run with an old cmd, in that case _cjobs is not applicable
		::vmap<StrId<CnodeIdx>,DepDigest> deps       ;
		StrId<CjobIdx>                    job_str_id ;
		if ( is_cur && +job<_cjobs.size() && _cjobs[+job] ) job_str_id = {_cjobs[+job]             } ;
		else                                                job_str_id = {job->unique_name(cmd_crc)} ;
		//
		for( auto const& [d,dd] : repo_deps ) {
			if ( +d<_cnodes.size() && _cnodes[+d] ) deps.emplace_back( _cnodes[+d] , dd ) ;
			else                                    deps.emplace_back( d->name()   , dd ) ;
		}
		//
		OMsgBuf( CacheRpcReq{ .proc=CacheRpcProc::Download , .job=job_str_id , .repo_deps=deps } ).send(_fd) ;
		auto    reply   = _imsg.receive<CacheRpcReply>( _fd , Maybe/*once*/ ) ;
		NodeIdx repo_i  = 0                                                   ;
		NodeIdx cache_i = 0                                                   ;
		if ( is_cur && reply.job_id && job_str_id.is_name()) grow(_cjobs,+job) = reply.job_id ;
		if (+reply.dep_ids)
			for( auto const& [d,_] : repo_deps ) {
				SWEAR( repo_i<deps.size() , repo_i,deps.size() ) ;
				if (deps[repo_i++].first.is_name()) {
					SWEAR( cache_i<reply.dep_ids.size() , cache_i,reply.dep_ids.size() ) ;
					grow(_cnodes,+d) = reply.dep_ids[cache_i++] ;
				}
			}
		//
		trace("hit_info",reply.hit_info) ;
		if (reply.hit_info>=CacheHitInfo::Miss) return {.hit_info=reply.hit_info} ;
		//
		::string  rf               = run_file( job_str_id.is_name()?job_str_id.name:job->unique_name(cmd_crc) , reply.key , reply.key_is_last ) ;
		SyncGuard cache_sync_guard { _server_file_sync                                      }                                                   ;
		AcFd      download_fd      { {_dir_fd,rf+"-data"} , {.sync_guard=&cache_sync_guard} }                                                   ; // open as soon as possible as entry could disappear
		AcFd      info_fd          { {_dir_fd,rf+"-info"} , {.sync_guard=&cache_sync_guard} }                                                   ; // .
		return { .hit_info=reply.hit_info , .job_info=deserialize<JobInfo>(info_fd.read()) , .data_fd=::move(download_fd) } ;
	}

	// write targets on disk and set their sig, targets with an empty name are skipped
	void CacheServerSide::_extract( AcFd&& fd , Zlvl zlvl , ::vmap_s<TargetDigest>&/*inout*/ targets , SyncGuard&/*inout*/ repo_sync_guard ) {
		Trace trace(CacheChnl,"_extract",targets.size(),zlvl) ;
		#if !HAS_ZLIB
			throw_if( zlvl.tag==ZlvlTag::Zlib , "cannot uncompress without zlib" ) ;
		#endif
		#if !HAS_ZSTD
			throw_if( zlvl.tag==ZlvlTag::Zstd , "cannot uncompress without zstd" ) ;
		#endif
		//
		NodeIdx n_copied = 0 ;
		try {
			// header is sent by upload with OMsgBuf, but IMsgBuf does not support corrupted data
			using     Hdr        = ::pair<MsgBuf::Len,::vector<DiskSz>>                      ;
			size_t    hdr_sz     = serialize(Hdr(0,::vector<DiskSz>(targets.size()))).size() ;
			auto      target_szs = deserialize<Hdr>(fd.read(hdr_sz)).second                  ; throw_unless( target_szs.size()==targets.size() , "corrupted cache entry" ) ;
			InflateFd data_fd    { ::move(fd) , zlvl }                                       ;
			//
			for( NodeIdx ti : iota(targets.size()) ) {
				auto&           entry = targets[ti]            ;
				::string const& tn    = entry.first            ;
				FileTag         tag   = entry.second.sig.tag() ;
				DiskSz          sz    = target_szs[ti]         ;
				if (!tn) { data_fd.receive_to( AcFd("/dev/null",{.flags=O_WRONLY}) , sz ) ; continue ; }
				n_copied = ti+1 ;                                                                        // this is a protection, so record n_copied *before* action occurs
				repo_sync_guard.change(tn) ;
				trace("to",tag,sz,tn) ;
				switch (tag) {
					case FileTag::None :
					case FileTag::Dir  : unlnk(tn,{.dir_ok=false}) ; break ;                             // if we do not want the target, avoid unlinking potentially existing sub-files
					case FileTag::Lnk  : {
						throw_unless( sz<=PATH_MAX , "corrupted cache entry" ) ;
						::string t = data_fd.read(sz) ;                                                  // data_fd must be read once
						try                     {                            sym_lnk(tn,t) ; }
						catch (::string const&) { unlnk(tn,{.dir_ok=true}) ; sym_lnk(tn,t) ; }
					} break ;
					case FileTag::Empty :
					case FileTag::Exe   :
					case FileTag::Reg   : {
						AcFd                                  fd {       tn , { .flags=O_WRONLY|O_TRUNC|O_CREAT|O_NOFOLLOW , .mod=mode_t(tag==FileTag::Exe?0777:0666) , .err_ok=true } } ;
						if (!fd) { unlnk(tn,{.dir_ok=true}) ; fd = AcFd( tn , { .flags=O_WRONLY|O_TRUNC|O_CREAT|O_NOFOLLOW , .mod=mode_t(tag==FileTag::Exe?0777:0666)                } ) ; }
						data_fd.receive_to( fd , sz ) ;                                                  // data_fd must be read once
					} break ;
				DF}                                                                                      // NO_COV
				entry.second.sig = FileSig(tn) ;                                                         // target digest is not stored in cache
			}
		} catch(::string const& e) {
			trace("failed",e,n_copied) ;
			for( NodeIdx ti : iota(n_copied) ) if (+targets[ti].first) unlnk(targets[ti].first) ;        // clean up partial job
			trace("throw") ;
			throw ;
		}
	}

	// if !need_content, content may not be downloaded, in that case targets are recorded as if they had been downloaded then unlinked by user
	CacheServerSide::DownloadDigest CacheServerSide::download( Job job , Rule::RuleMatch const& match , bool incremental_ok , bool need_content ) {
		Trace trace(CacheChnl,"download",job,STR(incremental_ok),STR(need_content)) ;
		// provide node actual crc as this is the hit criteria
		::vmap<Node,DepDigest> deps ;
		for( Dep const& d : job->deps ) {
			DepDigest dd = d ;
			dd.set_crc(d->crc,d->ok()==No) ;
			deps.emplace_back(d,dd) ;
		}
		DownloadDigest res             = _lookup(job,deps,job->rule()->crc->cmd) ;
		SyncGuard      repo_sync_guard { g_config->server_file_sync }            ;
		//
		if (res.hit_info<=CacheHitInfo::Hit) {                                                     // actually download targets
			Zlvl zlvl = res.job_info.start.start.zlvl ;
			//
			JobEndRpcReq          & end      = res.job_info.end ;
			JobDigest<>           & digest   = end.digest       ; throw_if( digest.incremental && !incremental_ok , "cached job was incremental while a non-incremental build was asked" ) ;
			::vmap_s<TargetDigest>& targets  = digest.targets   ;
			::vmap_s<FileAction>    actions  ;
			//
			// job is remade to get content of its targets if needed later, but nothing does it for sources
			for( auto const& [tn,_] : targets ) {
				if (need_content) break ;
				Node t { New , tn } ;
				t->set_buildable() ;
				need_content = t->is_src_anti() ;
			}
			res.has_content = need_content ;
			//
			::uset_s kept ;
			if (!need_content) {
				auto is_side = [](auto const& e) { return !e.second.tflags[Tflag::Target] ; } ;    // ignore side targets as no job can officially depend on them
				::erase_if( targets , is_side ) ;
				for( auto& [tn,td] : targets ) {
					throw_unless( td.crc.valid() , "corrupted cache entry" ) ;
					Node    t      { New , tn }                                                ;
					FileSig sig    { tn , {.sync_guard=&repo_sync_guard} }                     ;
					bool    sig_ok = sig.exists() && !sig.no_file() && sig==t->sig.sig         ;
					bool    crc_ok = t->has_actual_job(job) && !+t->polluted && t->crc==td.crc ;
					// if target on disk is known to be what would be downloaded, keep it, else leave no file
					if ( sig_ok && crc_ok ) {
						td.sig = sig ;
						kept.insert(tn) ;
					} else {
						td.sig = td.sig.tag() ;
						// ensure no stale file is left even if target is not known by job yet (e.g. star targets)
						auto it = ::lower_bound( job->targets() , t ) ;
						if ( it==job->targets().end() || *it!=t )
							actions.emplace_back( tn , FileAction({ .tag=FileActionTag::Unlink , .tflags=td.tflags , .crc=t->crc , .sig=t->sig.sig }) ) ;
					}
				}
			}
			for( auto const& [t,a] : job->pre_actions(match,true/*no_incremental*/) ) {
				if (!need_content) {
					bool side = a.tag<=FileActionTag::HasFile && !a.tflags[Tflag::Target] ;
					if ( a.tag==FileActionTag::Mkdir            ) continue ;                       // no file to put in dirs
					if ( kept.contains(t->name())               ) continue ;
					if ( side && a.tag==FileActionTag::Uniquify ) continue ;                       // not overwritten as job does not run
					if ( side && !t->has_actual_job(job)        ) continue ;                       // now produced by another job
				}
				actions.emplace_back( t->name() , a ) ;
			}
			//
			trace("download",targets.size(),zlvl,STR(need_content)) ;
			res.file_actions_msg = do_file_actions( /*out*/::ref(::vector_s())/*unlnks*/ , /*out*/::ref(false)/*incremental*/ , ::move(actions) , &repo_sync_guard ) ;
			if (need_content) _extract( ::move(res.data_fd) , zlvl , targets , repo_sync_guard ) ;
			end.end_date = New ;                                                                   // date must be after files are copied
			trace("done") ;
		}
		return res ;
	}

	// a status only hit leaves no file, download incremental targets just before running job so that it starts from them, best effort
	void CacheServerSide::download_seeds(Job job) {
		Trace trace(CacheChnl,"download_seeds",job) ;
		auto status_only = [&](Node t) { return t->has_actual_job(job) && t->not_downloaded() ; } ;
		if (::none_of(job->targets(),status_only)) return ;                                                        // fast path
		try {
			// job->deps may have been modified since last hit, use recorded ones (if last run is not a hit, they may be unsuitable for a lookup)
			// end_date is recorded after digest, hence if it is present, digest is complete
			JobInfo last = job.job_info() ; if ( last.start.pre_start.seq_id!=SeqId(-1) || !last.end.end_date ) return ;
			last.chk() ;
			//
			NodeIdx                n_statics = 0 ;
			::vmap<Node,DepDigest> deps      ;
			for( auto& [dn,dd] : last.end.digest.deps ) {
				if (!dd.is_crc) { throw_if( +dd.accesses() , "no crc for ",dn ) ; dd.set_crc(Crc::None,dd.err) ; } // as in commit
				deps.emplace_back( Node(New,dn) , dd ) ;
				n_statics += dd.dflags[Dflag::Static] ;
			}
			if (last.start.rule_crc_cmd==job->rule()->crc->cmd) {                                                  // cache server crashes if static deps are incoherent
				for( Dep const& d : job->deps ) n_statics -= d.dflags[Dflag::Static] ;
				throw_if( n_statics , "incoherent static deps" ) ;
			}
			DownloadDigest entry  = _lookup(job,deps,last.start.rule_crc_cmd) ; if (entry.hit_info>CacheHitInfo::Hit) return ;
			JobDigest<>  & digest = entry.job_info.end.digest                 ;
			if (digest.targets_crc!=last.end.digest.targets_crc) return ;                                          // entry has been replaced
			//
			SyncGuard repo_sync_guard { g_config->server_file_sync } ;
			bool      found           = false                        ;
			for( auto& [tn,td] : digest.targets ) {
				Node    t       { New , tn }                                                           ; t->set_buildable() ;
				FileSig sig     { tn , {.sync_guard=&repo_sync_guard} }                                ;
				bool    is_side = !td.tflags[Tflag::Target]                                            ;
				bool    is_old  = is_side && t->has_actual_job(job) && sig.exists() && sig==t->sig.sig ;
				// any existing content is a legal starting point, but side targets of a previous run would not be coherent with downloaded official ones
				if (
					td.tflags[Tflag::Incremental]
				&&	td.sig.tag()>=FileTag::Target
				&&	!t->is_src_anti()
				&&	!t->busy
				&&	( is_side ? !t->has_actual_job() || t->has_actual_job(job) : status_only(t) )
				&&	( is_old || sig.tag()==FileTag::None )
				) {
					if (is_old) unlnk(tn,{.sync_guard=&repo_sync_guard}) ;
					found = true ;
				} else {
					tn.clear() ;
				}
			}
			trace("found",STR(found)) ;
			if (!found) return ;
			//
			_extract( ::move(entry.data_fd) , entry.job_info.start.start.zlvl , digest.targets , repo_sync_guard ) ;
			for( auto const& [tn,td] : digest.targets ) {
				if (!tn) continue ;
				Node t { New , tn } ;
				if ( !td.tflags[Tflag::Target] && td.crc!=t->crc ) t->polluted = Polluted::Job ;                   // as in end_analyze
				t->set_crc_date( td.crc , {td.sig,New} ) ;
				t->actual_job    = job       ;
				t->actual_tflags = td.tflags ;
			}
		} catch (::string const& e) { trace("throw",e) ; }                                                         // start from scratch
	}

	void CacheServerSide::commit( Job job , CacheUploadKey upload_key , bool was_missing_audit , bool force , Crc targets_crc ) {
		Trace trace(CacheChnl,"Cache::commit",upload_key,job,_server_file_sync) ;
		//
		JobInfo job_info = job.job_info() ;
		if (!( +job_info.start && +job_info.end )) {                     // we need a full report to cache job
			trace("no_ancillary_file") ;
			server_dismiss(upload_key) ;
			throw "no ancillary file"s ;
		}
		//
		job_info.update_digest() ;                                       // ensure cache has latest crc available
		// check deps
		::vmap<StrId<CnodeIdx>,DepDigest> repo_deps ;
		for( auto const& [dn,dd] : job_info.end.digest.deps ) {
			if ( +dd.is_crc && !dd.never_match() ) {
				repo_deps.emplace_back(dn,dd) ;
			} else if (!dd.accesses()) {
				DepDigest dd2 = dd ; dd2.set_crc( Crc::None , dd.err ) ; // no need for a crc if dep is not accessed
				repo_deps.emplace_back(dn,dd2) ;
			} else {
				trace("not_a_crc_dep",dn,dd) ;
				server_dismiss(upload_key) ;
				throw cat("dep has no valid crc : ",dn) ;
			}
		}
		job_info.cache_cleanup() ;                                       // defensive programming : remove useless/meaningless info
		::string job_info_str = serialize(job_info) ;
		{	SyncGuard sync_guard { _server_file_sync                                                                                                              } ;
			AcFd      ifd        { {_dir_fd,reserved_file(upload_key)+"-info"} , {.flags=O_WRONLY|O_CREAT|O_TRUNC,.mod=0444,.sync_guard=&sync_guard,.umask=umask} } ;
			ifd.write(job_info_str) ;
		}
		//
		StrId<CjobIdx> job_str_id ;
		if ( +job<_cjobs.size() && _cjobs[+job] ) job_str_id = {_cjobs[+job]      } ;
		else                                      job_str_id = {job->unique_name()} ;
		CacheRpcReq crr {
			.proc           = CacheRpcProc::Commit
		,	.job            = job_str_id
		,	.repo_deps      = ::move(repo_deps)
		,	.override_first = was_missing_audit                          // if previous run was missing audit, it was may_rerun and this run replaces previous commit
		,	.force          = force                                      // force update if entry already exists
		,	.targets_crc    = targets_crc
		,	.total_z_sz     = job_info.end.total_z_sz
		,	.job_info_sz    = job_info_str.size()
		,	.exe_time       = job_info.end.digest.exe_time
		,	.upload_key     = upload_key
		} ;
		trace("req",crr) ;
		OMsgBuf(crr).send(_fd) ;
		trace("done") ;
	}

	void CacheServerSide::server_dismiss(CacheUploadKey upload_key) {
		OMsgBuf( CacheRpcReq{ .proc=CacheRpcProc::Dismiss , .upload_key=upload_key } ).send(_fd) ;
	}

}
