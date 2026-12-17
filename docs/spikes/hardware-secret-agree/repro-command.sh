#!/bin/sh
cd "$(dirname "$0")"
swiftc -O -o /tmp/hardware-secret-agree Spike.swift && /tmp/hardware-secret-agree
