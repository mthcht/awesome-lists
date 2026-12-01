rule Trojan_Win32_SlateClaw_ZZ_2147983087_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SlateClaw.ZZ!sms"
        threat_id = "2147983087"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SlateClaw"
        severity = "Critical"
        info = "sms: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {ce f6 e7 9d d1 f2 c6 1b 5f 26 5d a1 7d 73 a2 15}  //weight: 10, accuracy: High
        $x_10_2 = {a7 8d 66 02 af 13 9e 51 4e 9a aa 4a 77 d6 60 f6}  //weight: 10, accuracy: High
        $x_10_3 = "00c7f97d14184b07ace0a0f4268c2702e266ee10331e8849e91dc73c8514f82a06f" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

