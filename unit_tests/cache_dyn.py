# This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
# Copyright (c) 2023-2026 Doliam
# This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
# This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

# cache is chosen by a function that fails or reads files that are not up-to-date

if __name__!='__main__' :

	import os.path as osp

	import lmake
	from lmake.rules import Rule

	lmake.manifest = (
		'Lmakefile.py'
	,	'src'
	,	'src2'
	)

	lmake.config.caches.my_cache  = { 'dir':osp.dirname(lmake.repo_root)+'/CACHE'  }
	lmake.config.caches.my_cache2 = { 'dir':osp.dirname(lmake.repo_root)+'/CACHE2' }

	class Filter(Rule) :              # fails if src2 contains fail
		target = r'{File:\w+}.filter'
		dep    = 'src2'
		cmd    = 'cat ; ! grep -q fail src2'

	class ChoiceFilter(Rule) :
		target = r'{File:\w+}.choicef'
		dep    = '{File}.filter'
		cmd    = 'if grep -q use2 ; then echo my_cache2 ; else echo my_cache ; fi'

	class DynStale(Rule) :
		target = r'{File:\w+}.dynt'
		dep    = 'src'
		def cache() : return open(f'{File}.choicef').read().strip()
		cmd    = 'cat'

	class DynRaise(Rule) :
		target = r'{File:\w+}.dyne'
		dep    = 'src'
		def cache() :
			if 'fail' in open(f'{File}.filter').read() : raise RuntimeError('bad content')
			return 'my_cache'
		cmd    = 'cat'

	class DynBad(Rule) :
		target = r'{File:\w+}.dynb'
		dep    = 'src'
		def cache() : raise RuntimeError('real failure')
		cmd    = 'cat'

	class DynUnknown(Rule) :
		target = r'{File:\w+}.dynu'
		dep    = 'src'
		def cache() : return open(f'{File}.filter').read().strip()
		cmd    = 'cat'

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

	def content(f) : return open(f).read()

	# a real failure is reported and static value is used
	repo('dynb')
	ut.lmake( 'x.dynb' , no_dynamic=1 , done=1 , new=... )

	# file read by function is stale as an upstream job is in error
	repo('dynt')
	ut.lmake( 'x.choicef' , done=2 , new=1 )
	print('fail',file=open('src2','w')) ; ut.lmake( 'x.choicef' , changed=1 , failed=1 , rc=1 )
	assert content('x.choicef')=='my_cache\n'
	for _ in range(2) : ut.lmake( 'x.dynt' , new=... , early_rerun=... , rc=1 )
	print('use2',file=open('src2','w')) ; ut.lmake( 'x.dynt' , changed=1 , done=3 )
	assert osp.isdir('../CACHE2/x.dynt') and not osp.exists('../CACHE/x.dynt')

	# idem, but the cache designated by the stale file contains job
	repo('A')
	ut.lmake( 'y.dynt' , early_rerun=... , done=3 , new=... )
	repo('dynt_cached')
	ut.lmake( 'y.choicef' , done=2 , new=1 )
	print('fail',file=open('src2','w')) ; ut.lmake( 'y.choicef' , changed=1 , failed=1 , rc=1 )
	ut.lmake( 'y.dynt' , new=... , early_rerun=... , rc=1 )
	print('use2',file=open('src2','w')) ; ut.lmake( 'y.dynt' , changed=1 , done=3 )

	# function fails because it reads a file left by a job in error
	repo('dyne')
	print('fail',file=open('src2','w')) ; ut.lmake( 'x.filter' , new=1     , failed=1                     , rc=1 )
	for _ in range(2) :                   ut.lmake( 'x.dyne'   , new=...   , early_rerun=...              , rc=1 )
	print('src2',file=open('src2','w')) ; ut.lmake( 'x.dyne'   , changed=1 , done=2 , early_rerun=...            )

	# cache computed by function does not exist
	repo('dynu')
	ut.lmake( 'x.dynu' , no_dynamic=1 , early_rerun=... , done=2 , new=... )
