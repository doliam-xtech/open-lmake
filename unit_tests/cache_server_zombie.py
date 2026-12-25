# This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
# Copyright (c) 2023-2026 Doliam
# This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
# This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

# check that a new lcache_server can be launched when the previous one is a zombie, i.e. it died while the lmake_server that launched it is still alive

import ut

if __name__!='__main__' :

	import lmake
	from lmake.rules import Rule,PyRule

	lmake.manifest = (
		'Lmakefile.py'
	,	'ut.py'
	)

	lmake.config.caches.my_cache = { 'dir':lmake.repo_root+'/../CACHE' }

	class Cached(Rule) :
		target = 'cached'
		cache  = 'my_cache'
		cmd    = 'echo cached'

	class Wait(PyRule) :
		target = 'wait'
		def cmd() :
			ut.trigger_sync(0)
			ut.wait_sync   (1)

else :

	import os
	import shutil
	import signal
	import time

	def mrkr_pid(admin_dir) :
		try                      : return int(open(f'{admin_dir}/server').read().split()[1])
		except FileNotFoundError : return None

	def state_ppid(pid) :
		try                      : state,ppid = open(f'/proc/{pid}/stat').read().rsplit(')',1)[1].split()[:2]
		except FileNotFoundError : return None,None
		return state,int(ppid)

	for r in ('A','B') :
		os.makedirs(r)
		shutil.copy('Lmakefile.py',r)
	os.makedirs('CACHE/LMAKE')
	print('size = 1<<20',file=open('CACHE/LMAKE/config.py','w'))

	os.chdir('B')
	ut.mk_syncs(2)
	os.chdir('../A')
	ut.mk_syncs(2)
	ut.lmake( 'cached' , done=1 , new=... )
	proc = ut.lmake( 'wait' , wait=False , done=1 , new=... )
	ut.wait_sync(0)

	for _ in range(100) :                                                            # lcache_server launched for previous lmake may still be finishing
		pid = mrkr_pid('../CACHE/LMAKE')
		if pid and state_ppid(pid)[1]==mrkr_pid('LMAKE') : break
		time.sleep(0.1)
	else :
		raise RuntimeError('lcache_server was not launched by running lmake_server')
	assert pid>1,f'bad pid {pid}'                                                    # ensure we do not kill the world
	os.kill(pid,signal.SIGKILL)
	for _ in range(100) :
		if state_ppid(pid)[0]=='Z' : break
		time.sleep(0.1)
	else :
		raise RuntimeError('lcache_server is not a zombie')

	os.chdir('../B')
	ut.lmake( 'cached' , hit_done=1 , new=... )

	os.chdir('../A')
	ut.trigger_sync(1)
	proc()
