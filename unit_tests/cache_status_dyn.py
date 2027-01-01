# This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
# Copyright (c) 2023-2026 Doliam
# This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
# This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

# upon cache hit, targets are only downloaded if their content is needed, else only their status is
# this file tests dynamic attributes, the files they read are needed on disk
# - repo A fills the cache
# - then each scenario runs in its own fresh repo, sharing the same cache

if __name__!='__main__' :

	import os.path as osp

	import lmake
	from lmake.rules import Rule

	lmake.manifest = (
		'Lmakefile.py'
	,	'src'
	,	'src2'
	,	'src3'
	)

	lmake.config.caches.my_cache  = { 'dir':osp.dirname(lmake.repo_root)+'/CACHE'  }
	lmake.config.caches.my_cache2 = { 'dir':osp.dirname(lmake.repo_root)+'/CACHE2' }

	def dyn_cache() : return File and 'my_cache'

	class Cached(Rule) :
		virtual = True
		cache   = 'my_cache'

	class Obj(Cached) :
		target = r'{File:\w+}.o'
		dep    = 'src'
		cmd    = 'cat src'

	class Exe(Cached) :
		target = r'{File:.*}.exe'
		deps   = { 'DEP' : '{File}' }
		cmd    = 'cat {DEP} ; echo exe'

	class Hidden(Cached) :
		target = r'{File:.*}.hid'
		cmd    = 'cat {File}'

	class HiddenRead(Rule) :
		target = r'{File:.*}.hrd'
		cmd    = 'cat {File}'

	class DynCache(Rule) :
		target = r'{File:.*}.dyn'
		deps   = { 'DEP' : '{File}' }
		cache  = dyn_cache
		cmd    = 'cat {DEP} ; echo dyn'

	class DynFstr(Rule) :
		target = r'{File:.*}.dynf'
		deps   = { 'DEP' : '{File}' }
		cache  = "{'my_cache' if File else ''}"
		cmd    = 'cat {DEP} ; echo dynf'

	class DynSrc(Rule) :
		target = r'{File:.*}.dyns'
		deps   = { 'DEP' : '{File}' }
		def cache() : return open('src2').read() and 'my_cache'
		cmd    = 'cat {DEP} ; echo dyns'

	class Choice(Cached) :            # contains the name of the cache to use
		target = r'{File:\w+}.choice'
		dep    = 'src3'
		cmd    = 'if grep -q 2 src3 ; then echo my_cache2 ; else echo my_cache ; fi'

	class DynDecl(Rule) :
		target = r'{File:\w+}.dynd'
		deps   = { 'DEP':'src' , 'CHOICE':'{File}.choice' }
		def cache() : return open(CHOICE).read().strip()
		cmd    = 'cat {DEP}'

	class DynHidden(Rule) :
		target = r'{File:\w+}.dynh'
		dep    = 'src'
		def cache() : return open(f'{File}.choice').read().strip()
		cmd    = 'cat'

	class Filter(Rule) :              # fails if src2 contains fail
		target = r'{File:\w+}.filter'
		dep    = 'src2'
		cmd    = 'cat ; ! grep -q fail src2'

	class CachedFilter(Cached) :
		target = r'{File:\w+}.cf'
		dep    = '{File}.filter'
		cmd    = 'cat'

	class IgnoreErr(Rule) :
		target = r'{File:\w+}.ign'
		deps   = { 'DEP':'src' , 'IGN':('{File}.cf','ignore_error') }
		cmd    = 'cat {DEP}'

	class IgnoreErrRead(Rule) :
		target = r'{File:\w+}.ignr'
		deps   = { 'DEP':'src' , 'IGN':('{File}.cf','ignore_error') }
		cmd    = 'cat {IGN} 2>/dev/null || echo none'

	class Mem(Cached) :
		target = r'{File:\w+}.mem'
		dep    = 'src3'
		cmd    = 'echo 10M ; cat'

	class DynRsrcs(Cached) :
		target    = r'{File:\w+}.dynr'
		dep       = 'src'
		def mem() : return open(f'{File}.mem').readline().strip()
		resources = { 'mem' : mem }
		cmd       = 'cat'

else :

	import os
	import os.path as osp

	import ut

	os.makedirs('CACHE/LMAKE')
	os.makedirs('CACHE2/LMAKE')
	print('size = 1<<20',file=open('CACHE/LMAKE/config.py' ,'w'))
	print('size = 1<<20',file=open('CACHE2/LMAKE/config.py','w'))
	top = os.getcwd()

	def repo(name) :
		print(f'\n### {name}',flush=True)
		os.chdir(top)
		os.makedirs(name+'/LMAKE')                           # ensure repo root is not ambiguous
		os.symlink('../Lmakefile.py',f'{name}/Lmakefile.py')
		os.chdir(name)
		print('src' ,file=open('src' ,'w'))
		print('src2',file=open('src2','w'))
		print('src3',file=open('src3','w'))

	def chk(*files) :
		for f in files : assert osp.lexists(f),f'{f} does not exist'

	def content(f) : return open(f).read()

	# when cache is dynamic, only files accessed to compute it are needed on disk
	def srcs(n) :
		print(f'src{n}'                       ,file=open('src' ,'w'))
		print('use2' if n==2 else f'use1 {n}' ,file=open('src3','w'))
	dyn_exes = ('x.o.dyn.exe','x.o.dynf.exe','x.o.dyns.exe','x.dynr.exe')
	repo('A')
	ut.lmake( 'x.o.hid' , rerun=... , may_rerun=... , done=2 , new=1 )
	ut.lmake( *dyn_exes , hit_done=... , hit_steady=... , done=... , may_rerun=... , rerun=... , early_rerun=... , new=... )
	for n in (1,2) :
		srcs(n)
		ut.lmake( 'x.dynd.exe' , 'x.dynh.exe' , changed=... , new=... , hit_done=... , hit_steady=... , early_rerun=... , done=... , steady=... )
	for d,n in ('CACHE',1),('CACHE2',2) :
		assert osp.isdir(f'../{d}/x.dynd') and osp.isdir(f'../{d}/x.dynh')

	repo('dyn')
	ut.lmake( *dyn_exes[:2] , hit_done=... , hit_steady=... , new=1 )
	chk(*dyn_exes[:2])                                                # function accesses no file
	ut.lmake( dyn_exes[2] , hit_done=... , hit_steady=... , new=1 )
	chk(dyn_exes[2])                                                  # function accesses a source

	# cache is chosen based on the content of a generated file, declared as a dep or not
	for ext in ('dynd','dynh') :
		repo(ext)
		srcs(1)
		ut.lmake( f'x.{ext}.exe' , hit_done=... , hit_steady=... , new=... )   # Lmakefile.py is accessed if function fails for lack of file
		chk(f'x.{ext}.exe')
		srcs(2)
		ut.lmake( f'x.{ext}.exe' , hit_done=... , hit_steady=... , changed=2 ) # my_cache contains no such entry
		chk(f'x.{ext}.exe')

	# dep is absent because of a status only hit and cannot be rebuilt as an upstream job is in error, which is ignored
	repo('ign')
	ut.lmake( 'x.cf.exe' , done=3 , new=1 )
	for opts in ((),('-a',)) :
		for ext in ('ign','ignr') :
			repo(f'ign{len(opts)}{ext}')
			ut.lmake( 'x.cf.exe' , new=1 , done=1 , hit_done=... , hit_steady=... )
			print('fail',file=open('src2','w'))
			ut.lmake( *opts , f'x.{ext}' , new=1 , changed=1 , failed=1 , done=1 )
			ut.lmake( *opts , f'x.{ext}'                                         ) # check up-to-date
			print('src2',file=open('src2','w'))
			ut.lmake( *opts , f'x.{ext}' , changed=1 , done=... , hit_done=... , hit_steady=... )
			if ext=='ignr' : assert content('x.ignr')=='src2\n'

	# other dynamic attributes may read files known by their status only
	repo('dynr')
	ut.lmake( 'x.dynr.exe' , hit_done=... , hit_steady=... , new=2 )
	print('changed',file=open('src','w'))
	ut.lmake( 'x.dynr' , changed=1 , hit_done=... , hit_steady=... , done=1 )
	assert content('x.dynr')=='changed\n'

	# -d and -D do not check (some) deps, but these must exist on disk if job runs
	repo('essential')
	ut.lmake( 'x.dynr.exe' , 'x.o.hid' , hit_done=... , hit_steady=... , new=2 )
	ut.lmake( '-d' , 'x.o.hrd' , hit_done=... , hit_steady=... , rerun=... , may_rerun=... , done=1 ) # dep was not known when job ran
	assert content('x.o.hrd')=='src\n'
	print('essential',file=open('src','w'))
	ut.lmake( '-d' , 'x.dynr' , changed=1 , hit_done=... , hit_steady=... , done=1 )
	assert content('x.dynr')=='essential\n'
