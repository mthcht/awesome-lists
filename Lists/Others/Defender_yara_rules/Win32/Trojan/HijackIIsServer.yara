rule Trojan_Win32_HijackIIsServer_A_2147984489_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/HijackIIsServer.A!wcontain"
        threat_id = "2147984489"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "HijackIIsServer"
        severity = "Critical"
        info = "wcontain: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {63 00 6d 00 64 00 2e 00 65 00 78 00 65 00 [0-32] 2f 00 63 00}  //weight: 10, accuracy: Low
        $x_10_2 = "powershell.exe" wide //weight: 10
        $x_10_3 = "certutil.exe" wide //weight: 10
        $x_10_4 = "curl.exe" wide //weight: 10
        $x_10_5 = "wget.exe" wide //weight: 10
        $x_10_6 = "mshta.exe" wide //weight: 10
        $x_10_7 = "appcmd.exe" wide //weight: 10
        $x_10_8 = "bitsadmin.exe" wide //weight: 10
        $x_10_9 = "msiexec.exe" wide //weight: 10
        $x_10_10 = "schtasks.exe" wide //weight: 10
        $x_10_11 = "wevtutil.exe" wide //weight: 10
        $x_10_12 = "whoami.exe" wide //weight: 10
        $x_10_13 = "\\net.exe" wide //weight: 10
        $x_10_14 = "reg.exe" wide //weight: 10
        $x_10_15 = "net1.exe" wide //weight: 10
        $x_10_16 = "nslookup.exe" wide //weight: 10
        $x_10_17 = "wmic.exe" wide //weight: 10
        $x_10_18 = "cscript.exe" wide //weight: 10
        $x_10_19 = "wscript.exe" wide //weight: 10
        $x_10_20 = "arp.exe" wide //weight: 10
        $x_10_21 = "installutil.exe" wide //weight: 10
        $x_10_22 = "netstat.exe" wide //weight: 10
        $x_10_23 = "forfiles.exe" wide //weight: 10
        $x_10_24 = "winrs.exe" wide //weight: 10
        $x_10_25 = "xcopy.exe" wide //weight: 10
        $x_10_26 = "robocopy.exe" wide //weight: 10
        $x_10_27 = "netsh.exe" wide //weight: 10
        $x_10_28 = "rundll32.exe" wide //weight: 10
        $x_10_29 = "rar.exe" wide //weight: 10
        $x_10_30 = "tasklist.exe" wide //weight: 10
        $x_10_31 = "7z.exe" wide //weight: 10
        $x_10_32 = "vssadmin.exe" wide //weight: 10
        $x_10_33 = "-accepteula" wide //weight: 10
        $x_10_34 = "wscript.shell" wide //weight: 10
        $x_10_35 = "runas.exe" wide //weight: 10
        $x_10_36 = "credwiz.exe" wide //weight: 10
        $x_10_37 = "qwinsta.exe" wide //weight: 10
        $x_10_38 = "quser.exe" wide //weight: 10
        $x_10_39 = {63 00 6f 00 6d 00 73 00 76 00 63 00 73 00 2e 00 64 00 6c 00 6c 00 [0-16] 6d 00 69 00 6e 00 69 00 64 00 75 00 6d 00 70 00}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

