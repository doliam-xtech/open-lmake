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
	,	'lower/dep'
	)

	# XXX : fix dynamic views
#	class Dut(PyRule) :
#		views   = { 'view' : {'upper':'upper.{Ad}','lower':'lower'} } # view is mounted for each job, so kernel has no cached info about its content
#		target  = r'dut.{Ad:\w+}'
#		autodep = '{Ad}'
#		def cmd() :
#			fd = os.open( 'view/dep' , os.O_RDONLY|os.O_CREAT , 0o644 ) # dep exists : nothing is created, it is merely opened for reading
#			print(os.read(fd,100).decode(),end='')
#			os.close(fd)

	for ad in lmake.autodeps :
		class Dut(PyRule) :
			name    = f'dut {ad}'
			views   = { 'view' : {'upper':f'upper.{ad}','lower':'lower'} } # view is mounted for each job, so kernel has no cached info about its content
			target  = f'dut.{ad}'
			autodep = ad
			def cmd() :
				fd = os.open( 'view/dep' , os.O_RDONLY|os.O_CREAT , 0o644 ) # dep exists : nothing is created, it is merely opened for reading
				print(os.read(fd,100).decode(),end='')
				os.close(fd)

else :

	import os

	import ut

	# check an existing file opened with O_CREAT is recorded as an existing dep, even when kernel has no cached info about it when open is called
	# such a situation is obtained with an overlay view, which is a fresh mount for each job
	# job must be done at first run, and rerun when file is modified

	open('test_overlay','w')
	try :
		os.setxattr('test_overlay','user.test',b'1')
	except OSError :
		print('cannot overlay',file=open('skipped','w')) # overlays need xattr to work
		exit()

	os.makedirs('lower',exist_ok=True)
	for ad in lmake.autodeps : os.makedirs(f'upper.{ad}',exist_ok=True)

	tgts  = [ f'dut.{ad}' for ad in lmake.autodeps ]
	n_ads = len(lmake.autodeps)

	print('v1',file=open('lower/dep','w'))
	ut.lmake( *tgts , new=1     , done=n_ads ) # check no rerun
	#
	print('v2',file=open('lower/dep','w'))
	ut.lmake( *tgts , changed=1 , done=n_ads ) # check dep is recorded
