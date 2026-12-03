rule Ransom_Win32_OlLock_AMTB_2147983333_0
{
    meta:
        author = "defender2yara"
        detection_name = "Ransom:Win32/OlLock!AMTB"
        threat_id = "2147983333"
        type = "Ransom"
        platform = "Win32: Windows 32-bit platform"
        family = "OlLock"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "Software\\OllieLock" ascii //weight: 2
        $x_1_2 = "OLLOCK1" ascii //weight: 1
        $x_2_3 = ".ollocktmp" ascii //weight: 2
        $x_1_4 = ".locked" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

