# This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
# Copyright (c) 2023-2026 Doliam
# This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
# This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

# when only the status of a job has been downloaded from the cache and it must then run, it starts from its incremental targets, as if they had been downloaded
# - repo A fills the cache
# - then each scenario runs in its own fresh repo, sharing the same cache

import ut

if __name__!='__main__' :

	import os.path as osp

	import lmake
	from lmake.rules import Rule,PyRule

	from step import cmd_sfx

	lmake.manifest = (
		'Lmakefile.py'
	,	'step.py'
	,	'ut.py'
	,	'src'
	,	'src2'
	)

	lmake.config.caches.my_cache = { 'dir':osp.dirname(lmake.repo_root)+'/CACHE' }

	class Cached(Rule) :
		virtual = True
		cache   = 'my_cache'

	# incremental targets are appended, so that their content shows what they started from
	class Seed(Cached) :
		target  = r'{File:\w+}.seed'
		targets = {
			'INC'  : ( r'{File:\w+}.seedi'         , 'incremental' )
		,	'STAR' : ( r'{File:\w+}.seedd/{*:\w+}' , 'incremental' )
		}
		side_targets = { 'SIDE' : ( r'{File:\w+}.seedl' , 'incremental' ) }
		dep          = 'src'
		cmd          = '''
			if [ $(cat src) = slow ] ; then echo >LMAKE/lmake/sync0 ; cat LMAKE/lmake/sync1 ; fi # same as ut.trigger_sync(0) ; ut.wait_sync(1)
			ltarget -i {File}.seedt
			mkdir -p {File}.seedd
			for f in {INC} {File}.seedd/a {SIDE} {File}.seedt ; do cat src >>$f ; done
			cat src
		'''

	class Mark(PyRule) :
		target = 'mark'
		dep    = 'ut.py'
		def cmd() : ut.trigger_sync(1)

	class SeedHidden(Cached) :                                        # src2 is only accessed if src contains more
		targets = { 'INC' : ( r'{File:\w+}.seedh' , 'incremental' ) }
		cmd     = 'if grep -q more src ; then cat src src2 ; else cat src ; fi >>{INC}'

	class Maybe(Cached) :           # incremental targets are left untouched if src contains keep
		target  = r'{File:\w+}.may'
		targets = {
			'INC'  : ( r'{File:\w+}.mayi'         , 'incremental' , 'optional' )
		,	'STAR' : ( r'{File:\w+}.mayd/{*:\w+}' , 'incremental'              )
		}
		side_targets = { 'SIDE' : ( r'{File:\w+}.mayl' , 'incremental' ) }
		dep          = 'src'
		cmd          = '''
			if ! grep -q keep src ; then
				mkdir -p {File}.mayd
				for f in {INC} {File}.mayd/a {SIDE} ; do cat src >>$f ; done
			fi
			cat src
		''' + cmd_sfx

	class Scratch(Cached) :
		target       = r'{File:\w+}.scr'
		side_targets = { 'SCRATCH' : r'{File:\w+}.tmp/{*:.*}' }
		dep          = 'src'
		cmd          = 'mkdir -p {File}.tmp/d ; for i in 1 2 3 ; do cat src >{File}.tmp/$i ; cat src >{File}.tmp/d/$i ; done ; cat src'

	class Exe(Cached) :
		target = r'{File:.*}.exe'
		deps   = { 'DEP' : '{File}' }
		cmd    = 'cat {DEP} ; echo exe'

else :

	import os

	os.makedirs('CACHE/LMAKE')
	print('size = 1<<20',file=open('CACHE/LMAKE/config.py','w'))
	top = os.getcwd()

	def set_cmd(sfx) :
		print(f'cmd_sfx={sfx!r}',file=open('step.py','w'))

	def repo(name) :
		print(f'\n### {name}',flush=True)
		os.chdir(top)
		os.makedirs(name+'/LMAKE')                           # ensure repo root is not ambiguous
		os.symlink('../Lmakefile.py',f'{name}/Lmakefile.py')
		os.chdir(name)
		ut.mk_syncs(2)
		set_cmd('')
		print('src' ,file=open('src' ,'w'))
		print('src2',file=open('src2','w'))

	def content(f) : return open(f).read()

	repo('A')
	for src in ('src','again') :        # incremental targets contain src, then src+again
		print(src,file=open('src','w'))
		ut.lmake( 'x.seed.exe' , 'y.seed.exe' , changed=... , new=... , done=4 )
	for src in ('src','more') :
		print(src,file=open('src','w'))
		ut.lmake( 'x.seedh.exe' , changed=1 , done=2 , new=... )
	print('src',file=open('src','w'))
	ut.lmake( 'x.may.exe' , 'x.scr.exe' , changed=1 , done=4 )

	seeds = ('x.seedi','x.seedd/a','x.seedl','x.seedt')
	def chk_seeds(ref) :
		for f in seeds : assert content(f)==ref,f'bad content for {f} : {content(f)!r} != {ref!r}'

	# when job runs after a status only hit, it starts from its incremental targets, as if they had been downloaded
	repo('seed')
	ut.lmake( 'x.seed.exe' , hit_done=... , hit_steady=... , new=1 )
	print('seed',file=open('src','w'))
	ut.lmake( 'x.seed.exe' , changed=1 , done=2 )
	chk_seeds('src\nseed\n')
	assert content('x.seed.exe')=='seed\nexe\n'
	ut.lmake( 'x.seed.exe' , *seeds[:2] )
	ut.lmake( '-I' , 'x.seed.exe' , bad_cache_download=1 , done=1 ) # job ran incrementally
	for f in seeds[:2] : assert content(f)=='seed\n'

	repo('seed_no_inc')
	ut.lmake( 'x.seed.exe' , hit_done=... , hit_steady=... , new=1 )
	print('seed_no_inc',file=open('src','w'))
	ut.lmake( '-I' , 'x.seed.exe' , changed=1 , done=2 )
	for f in seeds[:2] : assert content(f)=='seed_no_inc\n'
	ut.lmake( '-I' , 'x.seed.exe' )                         # job did not run incrementally

	# 2 status only hits in a row, job starts from the last one
	repo('seed_twice')
	ut.lmake( 'x.seed.exe' , hit_done=... , hit_steady=... , new=1 )
	print('again',file=open('src','w'))
	ut.lmake( 'x.seed.exe' , changed=1 , hit_done=... , hit_steady=... )
	print('seed_twice',file=open('src','w'))
	ut.lmake( 'x.seed.exe' , changed=1 , done=2 )
	chk_seeds('src\nagain\nseed_twice\n')

	# side targets of a run older than last hit must not be mixed with official targets coming from the cache
	repo('seed_old')
	print('old',file=open('src','w'))
	ut.lmake( 'x.seed.exe' , done=2 , new=1 )
	print('src',file=open('src','w'))
	ut.lmake( 'x.seed.exe' , changed=1 , hit_done=... , hit_steady=... )
	print('seed_old',file=open('src','w'))
	ut.lmake( 'x.seed.exe' , changed=1 , done=2 )
	chk_seeds('src\nseed_old\n')

	# other existing files are not overwritten
	repo('seed_by_hand')
	ut.lmake( 'x.seed.exe' , hit_done=... , hit_steady=... , new=1 )
	for f in ('x.seedi','x.seedl') : print('by hand',file=open(f,'w'))
	print('seed_by_hand',file=open('src','w'))
	ut.lmake( 'x.seed.exe' , changed=1 , done=2 )
	for f in ('x.seedi'  ,'x.seedl') : assert content(f)=='by hand\nseed_by_hand\n'
	for f in ('x.seedd/a','x.seedt') : assert content(f)=='src\nseed_by_hand\n'

	# deps are modified by a partial match before job runs
	repo('seed_hidden')
	ut.lmake( 'x.seedh.exe' , hit_done=... , hit_steady=... , new=2 )
	print('more'       ,file=open('src' ,'w'))
	print('seed_hidden',file=open('src2','w'))
	ut.lmake( 'x.seedh.exe' , changed=2 , done=2 )
	assert content('x.seedh')=='src\nmore\nseed_hidden\n'

	repo('seed_concurrent')
	ut.lmake( 'x.seed.exe' , hit_done=... , hit_steady=... , new=1 )
	print('slow',file=open('src','w'))
	p1 = ut.lmake( 'x.seed.exe'          , wait=False )
	ut.wait_sync(0)                                     # x.seed is running
	p2 = ut.lmake( 'x.seedi'    , 'mark' , wait=False ) # x.seed finishes once x.seedi has been analyzed
	p1( changed=... , done=... , started=... )
	p2( changed=... , done=... , started=... , new=... )
	chk_seeds('src\nslow\n')
	ut.lmake( 'x.seed.exe' , *seeds[:2] )

	# entry disappears between hit and run
	repo('seed_evicted')
	ut.lmake( 'y.seed.exe' , hit_done=... , hit_steady=... , new=1 )
	assert os.system('chmod -R u+w ../CACHE/y.seed ; rm -rf ../CACHE/y.seed')==0
	print('seed_evicted',file=open('src','w'))
	ut.lmake( 'y.seed.exe' , changed=1 , done=2 )
	assert content('y.seedi').endswith('seed_evicted\n')
	if content('y.seedi')=='seed_evicted\n' : ut.lmake( '-I' , 'y.seed.exe' ) # started from scratch, hence job did not run incrementally

	# without incremental targets, cached content is useless to run job
	repo('seed_none')
	ut.lmake( 'x.scr.exe' , hit_done=... , hit_steady=... , new=1 )
	assert os.system('chmod -R u+w ../CACHE/x.scr ; find ../CACHE/x.scr -name "*-data" -delete')==0
	print('seed_none',file=open('src','w'))
	ut.lmake( 'x.scr.exe' , changed=1 , done=2 )
	assert content('x.scr.exe')=='seed_none\nexe\n'

	# cmd is modified after a status only hit, job starts from the content generated with the old cmd
	repo('cmd')
	ut.lmake( 'x.may.exe' , hit_done=... , hit_steady=... , new=1 )
	set_cmd('echo new_cmd')
	ut.lmake( 'x.may.exe' , done=2 )
	assert content('x.may.exe')=='src\nnew_cmd\nexe\n'
	for f in ('x.mayi','x.mayd/a','x.mayl') : assert content(f)=='src\nsrc\n'

	# recorded info is truncated, e.g. because of a crash or a full disk : dont use it and dont crash cache server
	for i in range(1,8) :
		repo(f'trunc_info{i}')
		ut.lmake( 'x.may.exe' , hit_done=... , hit_steady=... , new=1 )
		job_data = 'LMAKE/lmake/local_admin/job_data'
		for f in os.listdir(job_data) : os.truncate(f'{job_data}/{f}',os.path.getsize(f'{job_data}/{f}')*i//8)
		print(f'trunc{i}',file=open('src','w'))
		ut.lmake( 'x.may.exe' , changed=1 , done=2 )
		assert content('x.mayi') in (f'trunc{i}\n',f'src\ntrunc{i}\n')
	repo('trunc_info')
	ut.lmake( 'x.may.exe' , hit_done=... , hit_steady=... , new=1 ) # cache is still alive
