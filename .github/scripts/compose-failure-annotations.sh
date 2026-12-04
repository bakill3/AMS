#!/bin/sh
# After a failed job: print every container's log, and raise an annotation for each
# container that is not running and healthy, with the end of its log, so the cause is
# readable from the run summary without downloading the logs.
docker compose ps -a --format '{{.Service}}\t{{.State}}\t{{.Health}}' | while IFS="$(printf '\t')" read -r service state health; do
    [ "$state" = "running" ] && { [ -z "$health" ] || [ "$health" = "healthy" ]; } && continue
    tail=$(docker compose logs --no-color --tail 15 "$service" 2>&1 | sed 's/%/%25/g' | tr '\n' '\r' | sed 's/\r/%0A/g')
    echo "::error title=${service} is ${state}${health:+ ($health)}::${tail}"
done
docker compose logs --no-color
