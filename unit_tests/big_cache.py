# This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
# Copyright (c) 2023-2026 Doliam
# This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
# This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

# a target above 2GB must go to the cache and come back : sendfile(2) transfers at most 0x7ffff000 bytes per call

sz = (2<<30) + (100<<20) # 2.1GB

if __name__!='__main__' :

	import lmake
	from lmake.rules import Rule

	lmake.manifest = ('Lmakefile.py',)

	lmake.config.caches.my_cache = { 'dir':lmake.repo_root+'/CACHE' }

	class Big(Rule) :
		target = 'big'
		cache  = 'my_cache'                                             # no compression, so file is sent as is
		cmd    = f'truncate -s {sz} {{target}} ; echo end >>{{target}}' # sparse, fast to create

else :

	import filecmp
	import os
	import shutil
	import stat

	import ut

	os.makedirs( 'CACHE/LMAKE' , mode=stat.S_ISGID|stat.S_IRWXU|stat.S_IRWXG )
	print('size     = 4<<30\nmax_rate = 1<<40',file=open('CACHE/LMAKE/config.py','w')) # the job is fast : do not let the cache refuse it for that

	ut.lmake( 'big' , done=1 ) # populate cache

	os.rename('LMAKE','LMAKE-bck')
	os.rename('big'  ,'big-bck'  )

	ut.lmake( 'big' , hit_done=1 ) # download from cache

	assert filecmp.cmp('big','big-bck',shallow=False) # compare by blocks : reading both files as str takes 3 times their size in memory
	os.unlink('big')                                  # big-bck is sparse, but neither big nor its copy in the cache are
	shutil.rmtree('CACHE')                            # dont leave 4GB behind us
