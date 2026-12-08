#!/bin/bash
mkdir -p logs && chown 1000:1000 logs
docker compose build pycryptodome
docker compose run pycryptodome make all
