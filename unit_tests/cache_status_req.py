# This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
# Copyright (c) 2023-2026 Doliam
# This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
# This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

# upon cache hit, targets are only downloaded if their content is needed, else only their status is
# this file tests options and concurrent commands
# - repo A fills the cache
# - then each scenario runs in its own fresh repo, sharing the same cache

import ut

if __name__!='__main__' :

	import os.path as osp

	import lmake
	from lmake.rules import Rule,PyRule

	lmake.manifest = (
		'Lmakefile.py'
	,	'ut.py'
	,	'src'
	,	'src2'
	)

	lmake.config.caches.my_cache = { 'dir':osp.dirname(lmake.repo_root)+'/CACHE' }

	class Cached(Rule) :
		virtual = True
		cache   = 'my_cache'

	class Obj(Cached) :
		target = r'{File:\w+}.o'
		dep    = 'src'
		cmd    = 'cat src'

	class Once(Cached) :
		target      = r'{File:\w+}.once'
		dep         = 'src'
		max_submits = 1
		cmd         = 'cat src'

	# tell test script job is running, then wait for it or for Mark
	class SlowMulti(Cached,PyRule) :
		targets = { 'A':r'{File:.*}.sma' , 'B':r'{File:.*}.smb' }
		deps    = { 'DEP':'{File}' , 'UT':'ut.py' }
		def cmd() :
			ut.trigger_sync(0)
			ut.wait_sync   (1)
			print(open(DEP).read(),end='',file=open(A,'w'))
			print('b'                    ,file=open(B,'w'))

	class Slow(PyRule) :
		target = r'{File:\w+}.slow'
		deps   = { 'SRC2':'src2' , 'UT':'ut.py' }
		def cmd() :
			ut.trigger_sync(0)
			ut.wait_sync   (1)
			print('slow')

	class Mark(PyRule) :
		target = 'mark'
		dep    = 'ut.py'
		def cmd() : ut.trigger_sync(1)

	class SlowObj(Cached) :
		target = r'{File:\w+}.slowo'
		deps   = { 'SLOW' : '{File}.slow' }
		cmd    = 'cat {SLOW}'

	class Exe(Cached) :
		target = r'{File:.*}.exe'
		deps   = { 'DEP' : '{File}' }
		cmd    = 'cat {DEP} ; echo exe'

	class Read(Rule) :
		target = r'{File:.*}.rd'
		deps   = { 'DEP' : '{File}' }
		cmd    = 'cat {DEP}'

else :

	import os
	import os.path as osp

	os.makedirs('CACHE/LMAKE')
	print('size = 1<<20',file=open('CACHE/LMAKE/config.py','w'))
	top = os.getcwd()

	def repo(name) :
		print(f'\n### {name}',flush=True)
		os.chdir(top)
		os.makedirs(name+'/LMAKE')                           # ensure repo root is not ambiguous
		os.symlink('../Lmakefile.py',f'{name}/Lmakefile.py')
		os.chdir(name)
		ut.mk_syncs(2)
		print('src' ,file=open('src' ,'w'))
		print('src2',file=open('src2','w'))

	def chk(*files) :
		for f in files : assert osp.lexists(f),f'{f} does not exist'

	repo('A')
	p = ut.lmake( 'x.o.exe' , 'x.once.exe' , 'x.slowo.exe' , wait=False )
	ut.wait_sync   (0)
	ut.trigger_sync(1)
	p( done=7 , new=... )

	repo('dry_run')
	ut.lmake( '-n' , 'x.o.exe' , job=2 , ETE=... , new=1 )
	ut.lmake( 'x.o.exe' , hit_done=... , hit_steady=... , new=... ) # src may already be known
	chk('x.o.exe')
	ut.lmake( '-n' , 'x.o.exe' )

	# a status only hit is not a submission, else getting content would not be allowed as max_submits=1
	repo('max_submits')
	ut.lmake( 'x.once.exe' , 'x.once.rd' , hit_done=... , hit_steady=... , done=1 , new=1 )
	chk('x.once.exe','x.once.rd')

	# targets of job asked on command line must be on disk
	repo('job')
	ut.lmake( '-R' , 'Exe' , '-J' , 'x.o.exe' , hit_done=... , hit_steady=... , new=1 )
	chk('x.o.exe')
	ut.lmake( '-R' , 'Obj' , '-J' , 'x.o' , hit_done=... , hit_steady=... )
	chk('x.o')
	ut.lmake( '-R' , 'Obj' , '-J' , 'x.o' )

	# as long as it has been downloaded once, a job does not care about its targets being removed by user
	os.unlink('x.o')
	ut.lmake( '-R' , 'Obj' , '-J' , 'x.o' )

	# 2 commands with different goals
	repo('concurrent')
	p1 = ut.lmake( 'x.slowo.exe'          , wait=False )
	ut.wait_sync(0)                                                                     # x.slow is running, x.slowo is waiting for it
	p2 = ut.lmake( 'x.slowo'     , 'mark' , wait=False )                                # x.slow finishes once x.slowo has been analyzed
	p1( done=... , hit_done=... , hit_steady=... , steady=... , started=... , new=... )
	p2( done=... , hit_done=... , hit_steady=... , steady=... , started=... , new=... )
	chk('x.slowo','x.slowo.exe')
	ut.lmake( 'x.slowo' , 'x.slowo.exe' )

	# idem, but status is asked last
	repo('concurrent2')
	p1 = ut.lmake( 'x.slowo'              , wait=False )
	ut.wait_sync(0)
	p2 = ut.lmake( 'x.slowo.exe' , 'mark' , wait=False )
	p1( done=... , hit_done=... , hit_steady=... , steady=... , started=... , new=... )
	p2( done=... , hit_done=... , hit_steady=... , steady=... , started=... , new=... )
	chk('x.slowo','x.slowo.exe')
	ut.lmake( 'x.slowo' , 'x.slowo.exe' )

	# x.o.sma is not in cache, p2 finds job already running while x.o is only known by its status
	repo('concurrent_miss')
	p1 = ut.lmake( 'x.o.sma'                                              , wait=False )
	ut.wait_sync(0)
	p2 = ut.lmake( 'x.o.sma.exe' , 'x.o.smb' , 'x.o.smb.exe.exe' , 'mark' , wait=False )
	p1( done=... , hit_done=... , hit_steady=... , steady=... , started=... , new=... )
	p2( done=... , hit_done=... , hit_steady=... , steady=... , started=... , new=... )
	chk('x.o.sma','x.o.smb','x.o.sma.exe','x.o.smb.exe.exe')
	ut.lmake( 'x.o.sma.exe' , 'x.o.smb' , 'x.o.smb.exe.exe' )
