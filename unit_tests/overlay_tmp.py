# This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
# Copyright (c) 2023-2026 Doliam
# This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
# This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

import lmake

if __name__!='__main__' :

	from lmake.rules import Rule,PyRule

	lmake.manifest = ('Lmakefile.py',)

	class Gen(Rule) :
		target  = r'{File:\w+}.h'
		cmd     = 'echo {File}'

	class Dut(PyRule) :
		target   = r'dut.{Ad:\w+}'
		tmp_view = '/tmp'
		views    = { '/tmp/merged' : {'upper':'/tmp/upper','lower':'.'} }               # an overlay that lies in tmp on top of repo
		autodep  = '{Ad}'
		def cmd() :
			try                      : print(open(f'/tmp/merged/{Ad}.h').read(),end='') # file does not exist at first run
			except FileNotFoundError : print('absent')

else :

	import os

	import ut

	# check a failed open of an absolute path under an overlay view that lies in tmp and has repo as lower dir is recorded as a dep on the file in repo
	# as this dep is buildable, it must be built and job must be rerun

	open('test_overlay','w')
	try :
		os.setxattr('test_overlay','user.test',b'1')
	except OSError :
		print('cannot overlay',file=open('skipped','w')) # overlays need xattr to work
		exit()

	ads   = lmake.autodeps
	n_ads = len(ads)
	#
	ut.lmake( *(f'dut.{ad}' for ad in ads) , may_rerun=n_ads , done=n_ads*2 )
	#
	for ad in ads : assert open(f'dut.{ad}').read()==f'{ad}\n',f'bad content for dut.{ad}'
