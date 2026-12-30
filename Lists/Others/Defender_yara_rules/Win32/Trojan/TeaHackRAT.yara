rule Trojan_Win32_TeaHackRAT_2147985592_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/TeaHackRAT!atmn"
        threat_id = "2147985592"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "TeaHackRAT"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "KEYLOGPUSH " wide //weight: 3
        $x_3_2 = "RESULT wipe-queued" wide //weight: 3
        $x_3_3 = "RESULT update reinstall-queued" wide //weight: 3
        $x_3_4 = "GrabScreenBytes" ascii //weight: 3
        $x_3_5 = "StartScreenLoop" ascii //weight: 3
        $x_1_6 = "exodus.wallet" wide //weight: 1
        $x_1_7 = "__Secure-next-auth.session-token" wide //weight: 1
        $x_1_8 = "RESULT campush " wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_3_*) and 2 of ($x_1_*))) or
            ((4 of ($x_3_*))) or
            (all of ($x*))
        )
}

