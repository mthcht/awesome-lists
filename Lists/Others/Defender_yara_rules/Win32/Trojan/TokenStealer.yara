rule Trojan_Win32_TokenStealer_AAB_2147984734_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/TokenStealer.AAB!AMTB"
        threat_id = "2147984734"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "TokenStealer"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "14"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "\\Token Grabber\\exe\\x64\\Release\\wmchost.pdb" ascii //weight: 10
        $x_1_2 = "??0_Lockit@std" ascii //weight: 1
        $x_1_3 = "?AV_Node_capture@std@@" ascii //weight: 1
        $x_1_4 = "CheckTokenMembership" ascii //weight: 1
        $x_1_5 = "_Mtx_lock" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

