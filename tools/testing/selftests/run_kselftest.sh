#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
#
# Run installed kselftest tests.
#
# make install appends one collection_<name>() function per installed
# collection, holding the commands that collection emits, followed by a
# final call to main.
#
BASE_DIR=$(realpath $(dirname $0))
cd $BASE_DIR
TESTS="$BASE_DIR"/kselftest-list.txt
if [ ! -r "$TESTS" ] ; then
	echo "$0: Could not find list of tests to run ($TESTS)" >&2
	exit 1
fi
available="$(cat "$TESTS")"

ROOT=$PWD

collection_func()
{
	echo "collection_$(echo "$1" | tr -- '-/.' '___')"
}

run_collection()
{
	echo ; echo "Running tests in $1"
	echo "========================================"
	[ -w /dev/kmsg ] && echo "kselftest: Running tests in $1" >> /dev/kmsg
	(cd "$1" && $(collection_func "$1"))
}

main()
{
	collections=$(echo "$available" | cut -d: -f1 | uniq)
	for collection in $collections ; do
		run_collection "$collection"
	done
}
