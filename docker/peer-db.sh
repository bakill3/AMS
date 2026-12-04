# Sourced by the MariaDB image on first initialisation: the database for the test-only
# peer server (compose profile "peer"), so it shares no tables with the main server.
docker_process_sql --database=mysql <<-EOSQL
	CREATE DATABASE IF NOT EXISTS \`ams_peer\`;
	GRANT ALL ON \`ams_peer\`.* TO '${MARIADB_USER}'@'%';
EOSQL
