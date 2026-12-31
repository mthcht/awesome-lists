rule Worm_Win32_IISNemes_A_2147984387_0
{
    meta:
        author = "defender2yara"
        detection_name = "Worm:Win32/IISNemes.A"
        threat_id = "2147984387"
        type = "Worm"
        platform = "Win32: Windows 32-bit platform"
        family = "IISNemes"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "21"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "NEMESIIS-RCE" ascii //weight: 10
        $x_10_2 = "NemesIIS Autohunt" ascii //weight: 10
        $x_1_3 = "random country loop" ascii //weight: 1
        $x_1_4 = "payload=" ascii //weight: 1
        $x_1_5 = "www.ipdeny.com" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_10_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Worm_Win32_IISNemes_GBA_2147984509_0
{
    meta:
        author = "defender2yara"
        detection_name = "Worm:Win32/IISNemes.GBA"
        threat_id = "2147984509"
        type = "Worm"
        platform = "Win32: Windows 32-bit platform"
        family = "IISNemes"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "16"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {0f 57 c0 0f 11 45 ?? 0f 57 c9 f3 0f 7f 4d ?? 48 8b 0d ?? ?? ?? ?? e8 ?? ?? ?? ?? 4c 8b c0 48 8b 15 ?? ?? ?? ?? 48 8d 4d ?? e8 ?? ?? ?? ?? 90}  //weight: 6, accuracy: Low
        $x_6_2 = {0f 57 c0 0f 11 45 ?? 0f 57 c9 f3 0f 7f 4d ?? 48 8b 0d ?? ?? ?? ?? e8 ?? ?? ?? ?? 4c 8b c0 48 8b 15 ?? ?? ?? ?? 48 8d 4d ?? e8 ?? ?? ?? ?? 90 4c 8d 45 ?? 48 8d 95 ?? ?? ?? ?? 48 8b 4c 24 ?? e8 ?? ?? ?? ?? 90 4c 8b 45}  //weight: 6, accuracy: Low
        $x_4_3 = "Dim r=HttpContext.Current.Response" ascii //weight: 4
        $x_4_4 = "';try{(New-Object Net.WebClient).DownloadFile('" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_6_*) and 1 of ($x_4_*))) or
            (all of ($x*))
        )
}

rule Worm_Win32_IISNemes_GBB_2147984510_0
{
    meta:
        author = "defender2yara"
        detection_name = "Worm:Win32/IISNemes.GBB"
        threat_id = "2147984510"
        type = "Worm"
        platform = "Win32: Windows 32-bit platform"
        family = "IISNemes"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {88 47 28 48 8d 4f 29 ?? 8b c6 49 8b d4 e8 29 00 0f 10 05 ?? ?? ?? ?? 0f 11 07 0f 10 0d ?? ?? ?? ?? 0f 11 4f 10 f2 0f 10 05 ?? ?? ?? ?? f2 0f 11 47 20 0f b6 05 ?? ?? ?? ?? 88 47 28 48 8d 4f 29 ?? 8b c6 49 8b d4 e8}  //weight: 4, accuracy: Low
        $x_4_2 = {41 b8 40 1f 00 00 48 8d [0-3] 48 8d 4c 24 ?? e8 ?? ?? ?? ?? 90}  //weight: 4, accuracy: Low
        $x_2_3 = "NEMESIIS-RCE:" ascii //weight: 2
        $x_2_4 = "NemesIIS Autohunt" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_4_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Worm_Win32_IISNemes_GBC_2147984511_0
{
    meta:
        author = "defender2yara"
        detection_name = "Worm:Win32/IISNemes.GBC"
        threat_id = "2147984511"
        type = "Worm"
        platform = "Win32: Windows 32-bit platform"
        family = "IISNemes"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = "cliudbet.com" ascii //weight: 2
        $x_1_2 = "/iispost.php" ascii //weight: 1
        $x_1_3 = "/images/SyncHost.exe" ascii //weight: 1
        $x_2_4 = "nrastar.com" ascii //weight: 2
        $x_1_5 = "ASP.NETWebAdminFiles/default.aspx" ascii //weight: 1
        $x_3_6 = "User-Agent: autohunt/1.0" ascii //weight: 3
        $x_2_7 = "robifirex.com" ascii //weight: 2
        $n_100_8 = {f1 d5 00 fa 4c 62 cc f4 0f 0b}  //weight: -100, accuracy: High
        $x_2_9 = {66 0f 6f 05 ?? ?? ?? ?? 66 0f 7f 85 ?? ?? ?? ?? 0f 28 0d ?? ?? ?? ?? 0f 11 08 0f 28 05 ?? ?? ?? ?? 0f 11 40 10 0f 28 0d ?? ?? ?? ?? 0f 11 48 20 0f 28 05 ?? ?? ?? ?? 0f 11 40 30 0f 28 0d ?? ?? ?? ?? 0f 11 48 40 0f b7 05 ?? ?? ?? ?? 66 89 41 50 c6 41 52 00}  //weight: 2, accuracy: Low
        $x_2_10 = {f2 0f 10 05 ?? ?? ?? ?? 48 8d 0d ?? ?? ?? ?? 8b 05 ?? ?? ?? ?? f2 0f 11 05 ?? ?? ?? ?? 89 05 ?? ?? ?? ?? e9 ?? ?? ?? ?? cc cc cc cc cc cc cc cc}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (not (any of ($n*))) and
        (
            ((2 of ($x_2_*) and 3 of ($x_1_*))) or
            ((3 of ($x_2_*) and 1 of ($x_1_*))) or
            ((4 of ($x_2_*))) or
            ((1 of ($x_3_*) and 1 of ($x_2_*) and 2 of ($x_1_*))) or
            ((1 of ($x_3_*) and 2 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Worm_Win32_IISNemes_B_2147984536_0
{
    meta:
        author = "defender2yara"
        detection_name = "Worm:Win32/IISNemes.B"
        threat_id = "2147984536"
        type = "Worm"
        platform = "Win32: Windows 32-bit platform"
        family = "IISNemes"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "/c schtasks /create /tn WinDefUpdBoot /tr" ascii //weight: 1
        $x_1_2 = "[>] payload sent -> " ascii //weight: 1
        $x_1_3 = "Sub R(__ctrl)" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Worm_Win32_IISNemes_C_2147984537_0
{
    meta:
        author = "defender2yara"
        detection_name = "Worm:Win32/IISNemes.C"
        threat_id = "2147984537"
        type = "Worm"
        platform = "Win32: Windows 32-bit platform"
        family = "IISNemes"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {ba 8c 35 9f ba 48 8b 0d ?? ?? ?? ?? e8}  //weight: 1, accuracy: Low
        $x_1_2 = {ba aa a0 83 22 48 8b 0d ?? ?? ?? ?? e8}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Worm_Win32_IISNemes_D_2147984538_0
{
    meta:
        author = "defender2yara"
        detection_name = "Worm:Win32/IISNemes.D"
        threat_id = "2147984538"
        type = "Worm"
        platform = "Win32: Windows 32-bit platform"
        family = "IISNemes"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {c6 04 01 b8 b8 01 00 00 00 48 6b c0 01 48 8b 4c 24 28 c6 04 01 57 b8 01 00 00 00 48 6b c0 02 48 8b 4c 24 28 c6 04 01 00 b8 01 00 00 00 48 6b c0 03 48 8b 4c 24 28 c6 04 01 07 b8 01 00 00 00 48 6b c0 04 48 8b 4c 24 28 c6 04 01 80 b8 01 00 00 00 48 6b c0 05 48 8b 4c 24 28 c6 04 01 c3}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Worm_Win32_IISNemes_GBD_2147984664_0
{
    meta:
        author = "defender2yara"
        detection_name = "Worm:Win32/IISNemes.GBD"
        threat_id = "2147984664"
        type = "Worm"
        platform = "Win32: Windows 32-bit platform"
        family = "IISNemes"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {0f 11 07 0f 28 0d ?? ?? ?? ?? 0f 11 4f 10 0f 28 05 ?? ?? ?? ?? 0f 11 47 20 0f 28 0d ?? ?? ?? ?? 0f 11 4f 30 0f b7 05 ?? ?? ?? ?? 66 89 47 40 0f b6 05 ?? ?? ?? ?? 88 47 42 48 8d 4f 43 4d 8b c4 49 8b d7 e8 ?? ?? ?? ?? c6 04 37 00}  //weight: 6, accuracy: Low
        $x_1_2 = "/c start /b powershell -nop -w hidden -enc " ascii //weight: 1
        $x_3_3 = "User-Agent: autohunt/1.0" ascii //weight: 3
        $x_3_4 = "Global\\AutoHuntSlot" ascii //weight: 3
        $x_1_5 = "ASP.NETWebAdminFiles/default.aspx" ascii //weight: 1
        $x_3_6 = "jiancai008.com" ascii //weight: 3
        $x_3_7 = "zhzy999.net" ascii //weight: 3
        $x_3_8 = "trustx.cc" ascii //weight: 3
        $x_2_9 = "Global\\FileSyncSlot" ascii //weight: 2
        $x_2_10 = "User-Agent: FileSync" ascii //weight: 2
        $n_100_11 = {f1 d5 00 fa 4c 62 cc f4 0f 0b}  //weight: -100, accuracy: High
    condition:
        (filesize < 20MB) and
        (not (any of ($n*))) and
        (
            ((1 of ($x_3_*) and 2 of ($x_2_*) and 2 of ($x_1_*))) or
            ((2 of ($x_3_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((2 of ($x_3_*) and 2 of ($x_2_*))) or
            ((3 of ($x_3_*))) or
            ((1 of ($x_6_*) and 1 of ($x_2_*) and 1 of ($x_1_*))) or
            ((1 of ($x_6_*) and 2 of ($x_2_*))) or
            ((1 of ($x_6_*) and 1 of ($x_3_*))) or
            (all of ($x*))
        )
}

