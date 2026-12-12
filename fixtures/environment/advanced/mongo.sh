#!/bin/sh
set -eu
export HOME=/tmp MONGODB_DISABLE_TELEMETRY=1
port=$1
password=$2
mkdir /tmp/mongo
mongod --dbpath /tmp/mongo --bind_ip 127.0.0.1 --port "$port" --wiredTigerCacheSizeGB 0.25 --fork --logpath /tmp/mongo.log --pidfilepath /tmp/mongo.pid
mongosh --quiet --host 127.0.0.1 --port "$port" --eval "db.getSiblingDB('admin').createUser({user:'aet',pwd:'$password',roles:['root']})"
mongod --dbpath /tmp/mongo --shutdown
exec mongod --dbpath /tmp/mongo --bind_ip 127.0.0.1 --port "$port" --wiredTigerCacheSizeGB 0.25 --auth
