#!/bin/sh
set -eu
export HOME=/tmp MONGODB_DISABLE_TELEMETRY=1
port=$1
password=$2
mkdir /tmp/mongo
# Never expose the final listener until initialization has completely stopped.
init_port=27018
[ "$port" != "$init_port" ] || exit 2
mongod --dbpath /tmp/mongo --bind_ip 127.0.0.1 --port "$init_port" --wiredTigerCacheSizeGB 0.25 --fork --logpath /tmp/mongo.log --pidfilepath /tmp/mongo.pid
mongosh --quiet --host 127.0.0.1 --port "$init_port" --eval "db.getSiblingDB('admin').createUser({user:'aet',pwd:'$password',roles:['root']})"
mongod --dbpath /tmp/mongo --shutdown
# The trusted probe must not compete with the initialization process.
touch /tmp/mongo-initialized
exec mongod --dbpath /tmp/mongo --bind_ip 127.0.0.1 --port "$port" --wiredTigerCacheSizeGB 0.25 --auth
