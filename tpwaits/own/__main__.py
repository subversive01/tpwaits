"""python3 -E -s -m tpwaits.own: the lab's form of "tpwaits run" with the own reader (tpwaits/own/main.py)."""
import sys

from .main import main

sys.exit(main())
