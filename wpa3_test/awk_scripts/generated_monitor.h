#pragma once

static const char *AWK_SCRIPT_monitor = R"awk(
BEGIN {
    # Print header so parser knows column layout
    "cat /proc/cpuinfo | grep -c processor" | getline ncores
    close("cat /proc/cpuinfo | grep -c processor")
    printf "# timestamp"
    for (I = 1; I <= ncores; I++) printf " cpu%d", I
    print " mem_available_kb airtime_pct rx_drops"
    fflush()

    #print "DEBUG: Monitoring started..." > "/deProcessManager.cppv/stderr";
    while (1) {
        # BusyBox awk on OpenWrt supports systime(); avoid spawning date every second.
        now = systime()
        Out = now

        # CPU staty
        while ((getline < "/proc/stat") > 0) {
            if ($1 ~ /^cpu[0-9]+$/) {
                T = $2 + $3 + $4 + $5 + $6 + $7 + $8 + $9; Id = $5 + $6
                if (Pt[$1] != "") {
                    Dt = T - Pt[$1]; Di = Id - Pid[$1]
                    Pct = Dt ? (Dt - Di) * 100 / Dt : 0
                    Out = Out " " int(Pct)
                }
                Pt[$1] = T; Pid[$1] = Id
            }
        } close("/proc/stat")

        # Memory info
        # MemAvailable excludes reclaimable page cache, iperf/pcap baseline does not look like a memory leak
        # Fall back to MemFree on very old kernels where MemAvailable is missing.
        Mem = -1; MemFree = -1
        while ((getline < "/proc/meminfo") > 0) {
            if ($1 == "MemAvailable:") { Mem = $2 }
            if ($1 == "MemFree:") { MemFree = $2 }
        } close("/proc/meminfo")
        if (Mem < 0) Mem = MemFree

        # Network drops
        RxDrops = 0
        while ((getline < "/proc/net/dev") > 0) {
            if ($0 ~ iface ":") {
                split($0, a, ":"); split(a[2], b, " "); Drops = b[4]
                if (PrevDrops != "") {
                    RxDrops = Drops - PrevDrops
                    if (RxDrops < 0) RxDrops = 0
                }
                PrevDrops = Drops
            }
        } close("/proc/net/dev")

        # WiFi Survey
        Cmd = "iw dev " iface " survey dump 2>/dev/null"
        Active = 0; Busy = 0; InUse = 0
        while ((Cmd | getline line) > 0) {
            if (line ~ /\[in use\]/) InUse = 1
            if (InUse && line ~ /active time:/) {
                Val = line
                sub(/^.*active time:[[:space:]]*/, "", Val)
                Active = Val + 0
            }
            if (InUse && line ~ /busy time:/) {
                Val = line
                sub(/^.*busy time:[[:space:]]*/, "", Val)
                Busy = Val + 0
                InUse = 0
            }
        } close(Cmd)

        if (PrevActive != "") {
            Da = Active - PrevActive; Db = Busy - PrevBusy
            Airtime = Da ? (Db * 100) / Da : 0
            if (Airtime < 0) Airtime = 0
            if (Airtime > 100) Airtime = 100
        }
        PrevActive = Active; PrevBusy = Busy

        # skip first data row
        if (length(Out) > 15) {
            print Out " " Mem " " int(Airtime) " " RxDrops
            fflush()
        }

        system("sleep " delay)
    }
})awk";
