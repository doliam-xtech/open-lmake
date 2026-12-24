# This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
# Copyright (c) 2023-2026 Doliam
# This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
# This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

# check that when job_exec receives a SIGTERM (e.g. when killed by an administrator), its job is killed (it must not survive job_exec) and is rerun

if __name__!='__main__' :

	import lmake
	from lmake.rules import Rule

	lmake.manifest = ('Lmakefile.py',)

	class Base(Rule) :
		side_targets = { 'LOG' : (r'log.{N:\d}','incremental','ignore') }
		cmd          = '''
			if [ -e {LOG} ] ; then echo start >>{LOG} ;           # 2nd run, no need to wait
			else                   echo start >>{LOG} ; sleep 3 ;
			fi
			echo end >>{LOG}
		'''

	class Direct(Base) :
		target = r'direct.{N:\d}'

	class KillDaemons(Base) :                 # job_exec is run in a child process
		target       = r'kill_daemons.{N:\d}'
		kill_daemons = True

	class CleanTmp(Base) :                    # job_exec is run in a grand-child process : one fork to clean tmp, one to kill daemons
		target          = r'clean_tmp.{N:\d}'
		mount_chroot_ok = True
		kill_daemons    = True

else :

	import os
	import os.path as osp
	import signal
	import time

	import ut

	def job_execs() :        # map pid to ppid
		res = {}
		for p in os.listdir('/proc') :
			if not p.isdigit() : continue
			try :
				if osp.basename(os.readlink(f'/proc/{p}/exe'))!='job_exec' : continue
				if os.readlink(f'/proc/{p}/cwd')!=os.getcwd()              : continue
				res[int(p)] = int(open(f'/proc/{p}/stat').read().rsplit(')',1)[1].split()[1])
			except OSError :
				pass         # process has vanished or belongs to another user
		return res

	for i,(rule,n_procs) in enumerate((('direct',1),('kill_daemons',2),('clean_tmp',3))) :
		log  = f'log.{i}'
		proc = ut.lmake( f'{rule}.{i}' , wait=False , lost=1 , done=1 )
		for _ in range(100) :
			if osp.exists(log) : break
			time.sleep(0.1)
		else :
			raise RuntimeError(f'{rule} did not start')
		ppids = job_execs()
		assert len(ppids)==n_procs,(rule,ppids)
		pid, = ( p for p,pp in ppids.items() if pp not in ppids )                        # only kill the one launched by lmake_server
		assert pid>1,f'bad pid {pid}'                                                    # ensure we do not kill the world
		os.kill(pid,signal.SIGTERM)
		proc()
		time.sleep(3)                                                                    # leave time for surviving job, if any, to finish
		assert open(log).read().split()==['start','start','end'],(rule,open(log).read())
