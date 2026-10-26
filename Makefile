.PHONY: start stop status

# Keep this local raftdev environment's Docker containers and data between runs.

start:
	node --import @oxc-node/core/register scripts/dev/raftdev-stack.ts start

stop:
	node --import @oxc-node/core/register scripts/dev/raftdev-stack.ts stop

status:
	node --import @oxc-node/core/register scripts/dev/raftdev-stack.ts status
