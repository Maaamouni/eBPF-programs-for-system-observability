ce tracepoint utilise dans disk I/O donne des informations sur disk I/O request.

## Usage de struct request.

Chaque Disk I/O request a une structure de donne dans le kernel nomme: *struct request*
C-a-d: Linux presente Disk I/O requests par *struct request*

```
BPF_MAP_TYPE_HASH : stockage de timestamp dans le kernel.
```

A ajouter:
```
kestrel_disk_io_latency_microseconds (fait)
kestrel_disk_io_requests_total
kestrel_disk_io_errors_total
```
```
