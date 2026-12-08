rule Trojan_Win64_QanakiRat_AMTB_2147983722_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/QanakiRat!AMTB"
        threat_id = "2147983722"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "QanakiRat"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "sc stop i8042prt >nul 2>" ascii //weight: 2
        $x_2_2 = "Yeni Kurban" ascii //weight: 2
        $x_2_3 = "chrome login data found" ascii //weight: 2
        $x_2_4 = "QANAKIRAT" ascii //weight: 2
        $x_2_5 = "SELECT encrypted_value FROM cookies WHERE name='ROBLOSECURITY'" ascii //weight: 2
        $x_2_6 = "sc stop WinDefend >nul 2>" ascii //weight: 2
        $n_100_7 = "Uninst.exe" ascii //weight: -100
        $n_100_8 = "Uninstaller.exe" ascii //weight: -100
        $n_100_9 = "Uninstal.exe" ascii //weight: -100
    condition:
        (filesize < 20MB) and
        (not (any of ($n*))) and
        (all of ($x*))
}

