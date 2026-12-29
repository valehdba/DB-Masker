import multiprocessing
import sys

if __name__ == "__main__":
    # Helper processes start this executable again: this call runs them and never returns.
    multiprocessing.freeze_support()

    from dbmasker.gui.app import main

    sys.exit(main())
