#!/bin/sh
TARGET_HOST="$1"
eval "ping -c 1 $TARGET_HOST"
