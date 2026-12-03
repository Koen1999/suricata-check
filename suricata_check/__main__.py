"""Main entrypoint for module referncing which can be used as a proxy for `suricata_check.suricata_check:main`."""

from suricata_check._suricata_check import main

__all__: list[str] = []

if __name__ == "__main__":
    main()
