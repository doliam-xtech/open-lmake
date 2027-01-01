# This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
# Copyright (c) 2023-2026 Doliam
# This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
# This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

# check ldebug generates a script that works, even if job has only hit the cache, refuses if a dep is not on disk, and handles redirections

if __name__!='__main__' :

	import os.path as osp
	import sys

	import lmake
	from lmake.rules import Rule,PyRule

	lmake.manifest = (
		'Lmakefile.py'
	,	'src'
	)

	lmake.config.caches.my_cache = { 'dir' : osp.dirname(lmake.repo_root)+'/CACHE' }

	class Obj(Rule) :
		cache  = 'my_cache'
		target = r'{File:\w+}.o'
		dep    = 'src'
		cmd    = 'cat src'

	class Exe(Rule) :
		cache   = 'my_cache'
		targets = { 'EXE' : r'{File:\w+}.exe' }
		deps    = { 'OBJ' : '{File}.o'         }
		cmd     = '[ ! -e no_file ] && cat {OBJ} >{EXE}' # no_file is a dep that does not exist

	class ShTarget(Rule) :
		target = 'sh_target'
		deps   = { 'SRC' : 'src' }
		cmd    = 'cat {SRC}'

	class ShDep(Rule) :
		targets = { 'DST' : 'sh_dep' }
		dep     = 'src'
		cmd     = 'cat >{DST}'

	class ShBoth(Rule) :
		target = 'sh_both'
		dep    = 'src'
		cmd    = 'cat'

	class PyTarget(PyRule) :
		target = 'py_target'
		deps   = { 'SRC' : 'src' }
		def cmd() : sys.stdout.write(open(SRC).read())

	class PyDep(PyRule) :
		targets = { 'DST' : 'py_dep' }
		dep     = 'src'
		def cmd() : open(DST,'w').write(sys.stdin.read())

	class PyBoth(PyRule) :
		target = 'py_both'
		dep    = 'src'
		def cmd() : sys.stdout.write(sys.stdin.read())

else :

	import os
	import pty
	import signal
	import subprocess as sp

	import ut

	def ldebug(*args,rc=0) :
		p = sp.run( ('ldebug','-n',*args) , stdout=sp.PIPE , stderr=sp.STDOUT , universal_newlines=True )
		print(p.stdout)
		assert p.returncode==rc , p.returncode
		return p.stdout

	os.makedirs('CACHE/LMAKE')
	print( "size  = 1<<20\nperm  = 'group'" , file=open('CACHE/LMAKE/config.py','w') )

	for d in ('fill','hit') :
		os.makedirs(d+'/LMAKE')                         # ensure repo root is not ambiguous
		os.symlink('../Lmakefile.py',d+'/Lmakefile.py')
		print('v1',file=open(d+'/src','w'))

	os.chdir('fill')
	ut.lmake( 'x.exe' , done=2 , new=1 )

	os.chdir('../hit')
	ut.lmake( '-a' , 'x.exe' , hit_done=2 , new=1 )
	ldebug('x.exe')                                 # job has never run in this repo

	for args in (('x.exe',),('-R','Exe','-J','x.exe')) :
		os.unlink('x.o')
		out = ldebug(*args,rc=1)
		assert 'dep not on disk : x.o'               in out
		assert 'consider : lmake -a '+' '.join(args)   in out
		assert open('x.exe').read()=='v1\n'                    # targets are left untouched
		ut.lmake( '-a' , *args , hit_steady=... , steady=... )
		script = ldebug(*args).split(' : ')[-1].strip()
		os.unlink('x.exe')
		sp.run( (script,) , stdin=sp.DEVNULL , check=True )
		assert open('x.exe').read()=='v1\n'

	targets = [ f'{lang}_{redir}' for lang in ('sh','py') for redir in ('target','dep','both') ]
	ut.lmake( *targets , done=6 )
	for key in ((),('-k','n')) :
		for t in targets :
			script = ldebug(*key,t).split(' : ')[-1].strip()
			os.unlink(t)
			master,slave = pty.openpty()
			os.write(master,b'c\n')                                                                                      # pdb command, job must not see it
			p = sp.Popen( (script,) , stdin=slave , stdout=open('log','w') , stderr=sp.STDOUT , start_new_session=True )
			try     : rc = p.wait(timeout=30)
			except  : os.killpg(p.pid,signal.SIGKILL) ; raise                                                            # e.g. job is waiting for keyboard
			finally : os.close(master) ; os.close(slave)
			log = open('log').read()
			print(key,t,log)
			assert rc==0                                            , rc
			assert open(t).read()=='v1\n'
			assert ('(Pdb)' in log)==( not key and t[:3]=='py_' )
