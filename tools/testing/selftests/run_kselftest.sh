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
	available=""
else
	available="$(cat "$TESTS")"
fi

ROOT=$PWD

usage()
{
	cat <<EOF
Usage: $0 [OPTIONS]
  -s | --summary		Accepted for compatibility, output is unchanged
  -t | --test COLLECTION:TEST	Run TEST from COLLECTION
  -c | --collection COLLECTION	Run all tests from COLLECTION
  -l | --list			List the available collection:test entries
  -n | --dry-run		Don't actually run any tests
  -h | --help			Show this usage info
EOF
	exit $1
}

collection_func()
{
	echo "collection_$(echo "$1" | tr -- '-/.' '___')"
}

run_collection()
{
	echo ; echo "Running tests in $1"
	echo "========================================"
	[ -w /dev/kmsg ] && echo "kselftest: Running tests in $1" >> /dev/kmsg
	($dryrun cd "$1" && $dryrun $(collection_func "$1"))
}

run_test()
{
	collection=${1%%:*}
	test=${1#*:}
	echo ; echo "Running tests in $collection"
	echo "========================================"
	[ -w /dev/kmsg ] && echo "kselftest: Running tests in $collection" >> /dev/kmsg
	if [ -n "$dryrun" ] ; then
		echo "cd $collection"
		echo "./$test"
		return
	fi
	(cd "$collection" && \
		((./$test > /tmp/$test 2>&1 && echo "selftests: $test [PASS]") || \
		 echo "selftests: $test [FAIL]"))
}

main()
{
	COLLECTIONS=""
	TESTS=""
	dryrun=""
	while true; do
		case "$1" in
			-s | --summary)
				shift ;;
			-t | --test)
				TESTS="$TESTS $2"
				shift 2 ;;
			-c | --collection)
				COLLECTIONS="$COLLECTIONS $2"
				shift 2 ;;
			-l | --list)
				echo "$available"
				exit 0 ;;
			-n | --dry-run)
				dryrun="echo"
				shift ;;
			-h | --help)
				usage 0 ;;
			"")
				break ;;
			*)
				usage 1 ;;
		esac
	done

	# Validate the selected collections and tests before running anything.
	for collection in $COLLECTIONS ; do
		found="$(echo "$available" | grep "^$collection:")"
		if [ -z "$found" ] ; then
			echo "No such collection '$collection'" >&2
			exit 1
		fi
	done
	for test in $TESTS ; do
		found="$(echo "$available" | grep "^${test}$")"
		if [ -z "$found" ] ; then
			echo "No such test '$test'" >&2
			exit 1
		fi
	done

	# Without a selection, run every collection.
	if [ -z "$COLLECTIONS" ] && [ -z "$TESTS" ] ; then
		COLLECTIONS=$(echo "$available" | cut -d: -f1 | uniq)
	fi

	for collection in $COLLECTIONS ; do
		run_collection "$collection"
	done
	for test in $TESTS ; do
		run_test "$test"
	done
}
