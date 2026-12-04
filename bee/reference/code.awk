# A unit's file with its comments and the inside of its strings and character literals made blanks: what
# build-unit's rules on types look at (port/UNITS.md). « awk -f code.awk <file> », in the C locale.
# Comments: « // » to the line's end, « /* … */ » nested. Strings: « "…" » with backslash escapes (a raw string,
# « r"…" », is refused before this runs). Character literals: « 'x' » and « '\…' »; a quote followed by anything
# else is a lifetime and stays. What is unterminated runs to the end of the file (rustc refuses such a file anyway).
BEGIN { RS = "\001" }
{
    s = $0
    n = length(s)
    i = 1
    while (i <= n) {
        c = substr(s, i, 1)
        d = substr(s, i + 1, 1)
        if (c == "/" && d == "/") {
            while (i <= n && substr(s, i, 1) != "\n")
                i++
            printf " "
            continue
        }
        if (c == "/" && d == "*") {
            depth = 1
            i += 2
            while (i <= n && depth > 0) {
                c = substr(s, i, 1)
                d = substr(s, i + 1, 1)
                if (c == "/" && d == "*") { depth++; i += 2 }
                else if (c == "*" && d == "/") { depth--; i += 2 }
                else i++
            }
            printf " "
            continue
        }
        if (c == "\"") {
            i++
            while (i <= n && substr(s, i, 1) != "\"") {
                if (substr(s, i, 1) == "\\")
                    i++
                i++
            }
            i++
            printf " "
            continue
        }
        if (c == "'" && d == "\\") {
            i += 2
            while (i <= n && substr(s, i, 1) != "'")
                i++
            i++
            printf " "
            continue
        }
        if (c == "'" && substr(s, i + 2, 1) == "'") {
            i += 3
            printf " "
            continue
        }
        printf "%s", c
        i++
    }
}
