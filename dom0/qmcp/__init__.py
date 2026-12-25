"""qmcp — the library qmcp-mgmt runs (the directory keeps its 1.x name).

One library behind every `qmcp.*` qrexec service (`services`), the operator's
`qmcp` command (`cli`, `fleet`) and its window (`gui`, `guimodel`). The installer puts it
under /usr/lib/qmcp/ in qmcp-mgmt; the service shim and the CLI shim add that
directory to sys.path and import from here.
"""
