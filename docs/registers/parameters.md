# Parameter register (versioned, mirrors Appendix C)

Rule: no numeric security parameter is invented. A value appears here only after the experiment or owner decision named in Appendix C. Development defaults, where one is needed to run code at all, are marked DEV-DEFAULT, are not a security guarantee, and are listed separately below the table.

| Parameter | Value | Status | Set by |
|---|---|---|---|
| P-n | | NOT SET | experiments E-L1 to E-L4 plus owner criteria O-1, O-2 |
| P-L | | NOT SET | E-L2 |
| P-theta | | NOT SET | E-L3, owner criteria |
| P-theta-alert | | NOT SET | owner |
| P-MINREG | | NOT SET | E-L6 |
| P-DEPTH | | NOT SET | E-L7 |
| P-LEDGER-RATE | | NOT SET | E-L5, poisoning test |
| P-ROT | | NOT SET | owner |
| P-STALE | | NOT SET | owner |
| P-LOOK-D | | NOT SET | corpus experiment, O-3 |
| P-TICK | | NOT SET | design decision |
| P-ANCHOR | | NOT SET | owner |
| P-HB-s | | NOT SET | per source |
| P-HB-TOL | | NOT SET | measurement |
| P-PRE, P-DELIV, P-MARGIN | | NOT SET | measurement |
| P-CLK, P-SKEW | | NOT SET | clock measurement |
| P-TOK-TTL | | NOT SET | latency measurement |
| P-CTR-MAX | | NOT SET | owner |
| P-LEN-SUBJ, P-LEN-BODY, P-LEN-HBODY, P-LEN-HRESP, P-LEN-FREAD, P-LEN-FWRITE | | NOT SET | owner |
| P-G3B-T, P-G3B-M | | NOT SET | measurement |
| P-INJ-K, P-INJ-FUZZ | | NOT SET | test budget |
| P-HDR | | NOT SET | contract |
| P-ROOTS | | NOT SET | admin path |
| P-HASHBLK | | NOT SET | design decision |
| P-TO-* (11 channel timeouts) | | NOT SET | latency measurement, gate M3 |

## Development defaults (DEV-DEFAULT, not a security guarantee)

| Parameter | DEV-DEFAULT value | Why a value is needed to develop |
|---|---|---|
| P-LEN-SUBJ | 998 | code needs a bound to test against |
| P-LEN-BODY | 1048576 | as above |
| P-LEN-HBODY | 1048576 | as above |
| P-LEN-HRESP | 1048576 | as above |
| P-LEN-FREAD | 1048576 | as above |
| P-LEN-FWRITE | 1048576 | as above |
| P-TOK-TTL | 300 seconds | as above |
| P-G3B-T | 2 seconds | as above |
| P-G3B-M | 64 MiB | as above |
| P-HASHBLK | 4096 | as above |
| P-INJ-K | 3 | test budget |
