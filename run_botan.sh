#!/bin/bash
mkdir -p logs && chown 1000:1000 logs

#Migrate tests to BOTAN Library format
sh -x migrate_KATs_2_Botan_format.sh

docker compose build --no-cache botan
docker compose run botan make -f Makefile.sogis
