# This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
# Copyright (c) 2023-2026 Doliam
# This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
# This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

# when an incremental star target of a previous run has disappeared and is not generated again, it must not be believed to still exist, whatever the reason :
# - job ran with -I and hence started from a virgin state
# - job hit the cache
# - target was polluted by another job
# - target was unlinked by user

if __name__!='__main__' :

	import os.path as osp

	import lmake
	from lmake.rules import Rule

	lmake.manifest = (
		'Lmakefile.py'
	,	'src'
	)

	lmake.config.caches.my_cache = { 'dir':osp.dirname(lmake.repo_root)+'/CACHE' }

	class IncStar(Rule) :
		target  = r'{File:\w+}.incs'
		targets = { 'INC' : ( r'{File:\w+}.incd/{*:\w+}' , 'incremental' ) }
		dep     = 'src'
		cache   = 'my_cache'
		cmd     = 'mkdir -p {File}.incd ; cat src >{File}.incd/$(cat src) ; cat src'

	class Read(Rule) :
		target = r'{File:.*}.rd'
		deps   = { 'DEP' : '{File}' }
		cmd    = 'cat {DEP}'

	class Pollute(Rule) :
		target       = r'{File:\w+}.pol'
		side_targets = { 'SIDE' : r'{File:\w+}.incd/old' }
		cmd          = 'echo polluted >{SIDE}'

else :

	import os

	import ut

	os.makedirs('CACHE/LMAKE')
	print('size = 1<<20',file=open('CACHE/LMAKE/config.py','w'))
	top = os.getcwd()

	def repo(name) :
		print(f'\n### {name}',flush=True)
		os.chdir(top)
		os.makedirs(name+'/LMAKE')                           # ensure repo root is not ambiguous
		os.symlink('../Lmakefile.py',f'{name}/Lmakefile.py')
		os.chdir(name)
		print('new',file=open('src','w'))

	def run_old() :
		print('old',file=open('src','w'))
		ut.lmake( '--cache-method=none' , 'x.incs' , 'x.incd/old.rd' , done=2 , new=1 )

	def chk() :
		assert open('x.incd/new').read()=='new\n'
		ut.lmake( 'x.incd/old.rd' , rc=1 , unlinked=... , steady=... , hit_done=... , hit_steady=... )
		ut.lmake( 'x.incd/old'    , rc=1                )
		ut.lmake( 'x.incd/new.rd' , done=1              )

	repo('A')
	ut.lmake( 'x.incs' , done=1 , new=1 )

	repo('cache')
	run_old()
	print('new',file=open('src','w'))
	ut.lmake( 'x.incs' , changed=1 , hit_done=... , hit_steady=... )
	chk()

	# as long as it is there, an old incremental target is valid
	repo('kept')
	run_old()
	print('new',file=open('src','w'))
	ut.lmake( '--cache-method=none' , 'x.incs' , changed=1 , done=1 )
	ut.lmake( 'x.incd/old.rd' , 'x.incd/new.rd' , done=1 )
	assert open('x.incd/old').read()=='old\n'

	repo('no_incremental')
	run_old()
	print('new',file=open('src','w'))
	ut.lmake( '-I' , '--cache-method=none' , 'x.incs' , changed=1 , done=1 )
	chk()

	# idem, but job had been run incrementally and old target is directly asked
	repo('no_incremental_direct')
	run_old()
	print('new',file=open('src','w'))
	ut.lmake( '--cache-method=none' , 'x.incs' , changed=1 , done=1 )
	ut.lmake( '-I' , '--cache-method=none' , 'x.incd/old.rd' , steady=... , done=... , unlinked=... , rc=1 )
	chk()

	repo('by_hand')
	run_old()
	os.unlink('x.incd/old')
	print('new',file=open('src','w'))
	ut.lmake( '--cache-method=none' , 'x.incs' , changed=1 , done=1 )
	chk()

	# idem, but target is directly asked
	repo('by_hand_direct')
	run_old()
	os.unlink('x.incd/old')
	print('new',file=open('src','w'))
	ut.lmake( '--cache-method=none' , 'x.incd/old.rd' , changed=1 , done=... , steady=... , unlinked=... , rc=1 )
	chk()

	# idem, but job has already run since then
	for opts in ((),('-a',)) :
		repo(f'by_hand_late{len(opts)}')
		run_old()
		print('new',file=open('src','w'))
		ut.lmake( '--cache-method=none' , 'x.incs' , changed=1 , done=1 )
		os.unlink('x.incd/old')
		ut.lmake( '--cache-method=none' , *opts , 'x.incd/old.rd' if opts else 'x.incd/old' , steady=1 , unlinked=... , rc=1 )
		chk()

	repo('polluted')
	run_old()
	ut.lmake( 'x.pol' , done=1 )
	print('new',file=open('src','w'))
	ut.lmake( '--cache-method=none' , 'x.incs' , changed=1 , done=1 )
	chk()
