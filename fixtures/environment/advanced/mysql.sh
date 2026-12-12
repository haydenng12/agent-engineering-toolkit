#!/bin/sh
set -eu
export HOME=/tmp
port=$1
password=$2
mkdir /tmp/mysql
mysqld --no-defaults --initialize-insecure --datadir=/tmp/mysql --log-error=/tmp/init.log
printf "ALTER USER 'root'@'localhost' IDENTIFIED BY '%s';\nCREATE USER 'aet'@'%%' IDENTIFIED BY '%s';\nGRANT ALL ON *.* TO 'aet'@'%%';\n" "$password" "$password" > /tmp/init.sql
exec mysqld --no-defaults --datadir=/tmp/mysql --socket=/tmp/mysql.sock --pid-file=/tmp/mysql.pid --port="$port" --bind-address=127.0.0.1 --mysqlx=OFF --skip-log-bin --skip-name-resolve --innodb-buffer-pool-size=64M --performance-schema=OFF --secure-file-priv=NULL --init-file=/tmp/init.sql
