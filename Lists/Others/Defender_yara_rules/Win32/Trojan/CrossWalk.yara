rule Trojan_Win32_CrossWalk_AW_2147983762_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/CrossWalk.AW!MTB"
        threat_id = "2147983762"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "CrossWalk"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {6a 40 68 00 10 00 00 50 6a 00 2b f8 ff 15 ?? ?? ?? ?? 6a 00 6a 00 57 56 89 45 f8 ff 15 ?? ?? ?? ?? 8b 7d f8 8d 45 fc 6a 00 50 ff 73 04 57 56 ff 15}  //weight: 2, accuracy: Low
        $x_1_2 = {6a 00 6a 00 57 68 00 10 40 00 6a 00 6a 00 ff d3 8b f0 6a ff 56 ff 15 ?? 10 41 00 56 ff 15 ?? 10 41 00 68 a0 86 01 00 ff 15}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

