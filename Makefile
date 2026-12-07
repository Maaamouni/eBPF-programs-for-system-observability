CC = ecc
CL = ecli

.PHONY: cpu memory network

dir = ./ebpf/src/
package = sudo $(CL) $(dir)package.json

cpu:
	$(CC) $(dir)cpu.bpf.c
	$(package)

memory:
	$(CC) $(dir)memory.bpf.c
	$(package)

network:
	$(CC) $(dir)network.bpf.c
	$(package)

help:
	@echo "Targets :"
	@echo "	make cpu						"
	@echo "	make memory					"
	@echo "	make network				"
