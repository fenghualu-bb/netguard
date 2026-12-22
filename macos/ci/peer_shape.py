"""Only report fixed categories for a known pair of synthetic loopback endpoints."""

LOOP = "127.0.0.1"
HEADERS = frozenset(("Proto Recv-Q Send-Q Local Foreign Address (state) State rxbytes txbytes "
                     "rhiwat shiwat pid process:pid epid eprocess:epid process eprocess "
                     "PID Process flags options rtime state gencnt flags1 usecnt rtncnt fltrs").split())


def schema(table, remote, local, expected):
    a = {LOOP + sep + str(remote) for sep in (".", ":")}
    b = {LOOP + sep + str(local) for sep in (".", ":")}
    pid = str(expected)

    def shape(field):
        if field in ("tcp4", "tcp46", "ESTABLISHED"):
            return field
        if field in a or field in b:
            return ("server" if field in a else "client") + (":" if ":" in field else ".")
        if field == pid or field.endswith(":" + pid):
            return "self" if field == pid else "name:self"
        if field in ("0", ":0") or field.endswith(":0"):
            return "zero"
        if field.isdigit():
            return "number"
        if ":" in field and field.rsplit(":", 1)[1].isdigit():
            return "name:number"
        return "other"

    header = []
    rows = []
    for line in table.splitlines():
        row = line.split()
        if row[:1] == ["Proto"] or ("Recv-Q" in row and "Send-Q" in row):
            header = [k if k in HEADERS else "?" for k in row[:24]]
        elif [k in a for k in row if k in a or k in b] == [True, False]:
            rows.append([shape(k) for k in row[:24]])
    return header, rows[:2]
