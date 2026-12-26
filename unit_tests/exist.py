# This file is part of the open-lmake distribution (git@github.com:doliam-xtech/open-lmake.git)
# Copyright (c) 2023-2026 Doliam
# This program is free software: you can redistribute/modify under the terms of the GPL-v3 (https://www.gnu.org/licenses/gpl-3.0.html).
# This program is distributed WITHOUT ANY WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

import lmake

if __name__!='__main__' :

	import os

	from lmake.rules import PyRule

	lmake.manifest = (
		'Lmakefile.py'
	,	'ref'
	)

	class Excl(PyRule) :
		target  = r'excl.{Ad:\w+}'
		autodep = '{Ad}'
		def cmd() :
			try                    : os.close(os.open('ref',os.O_WRONLY|os.O_CREAT|os.O_EXCL)) # ref exists, hence answer is EEXIST
			except FileExistsError : pass
			print(open('ref').read(),end='')

	class Opath(PyRule) :
		target  = r'opath.{Ad:\w+}'
		autodep = '{Ad}'
		def cmd() :
			os.close(os.open('ref',os.O_PATH))                                                 # only tells that ref exists
			print(open('ref').read(),end='')

else :

	import ut

	# check a job that first learns that a source exists, without reading it (EEXIST on exclusive creation or open with O_PATH), then reads it :
	# it must be done at first run, and rerun when the source is modified

	print('v1',file=open('ref','w'))

	tgts = [ f'{k}.{ad}' for k in ('excl','opath') for ad in lmake.autodeps ]
	n    = len(tgts)

	ut.lmake( *tgts , new=1     , done=n ) # check no rerun
	ut.lmake( *tgts                      ) # check targets are up-to-date
	print('v2',file=open('ref','w'))
	ut.lmake( *tgts , changed=1 , done=n ) # check ref is recorded as a dep
