#!/bin/bash
clang -O2 -g -target bpf -c feedback_loop.c -o feedback_loop.o
echo "[✓] eBPF program compiled: feedback_loop.o"
