rule Trojan_Win32_HarborRat_AMTB_2147983334_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/HarborRat!AMTB"
        threat_id = "2147983334"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "HarborRat"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "harbor_exploit.vbs" ascii //weight: 1
        $x_1_2 = "\\harbor_elevate.ps1" ascii //weight: 1
        $x_1_3 = "%TEMP%\\harbor_payload.ps1" ascii //weight: 1
        $x_1_4 = "\\harbor_iscsi.bat" ascii //weight: 1
        $x_1_5 = "captured credentials" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

