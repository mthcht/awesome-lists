rule Trojan_Win64_CrossWalk_AL_2147983777_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/CrossWalk.AL!MTB"
        threat_id = "2147983777"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "CrossWalk"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {48 8b d0 44 8d 4d 20 33 c9 41 b8 00 10 00 00 2b f0 ff 15 ?? ?? ?? ?? 48 8b e8 48 85 c0 0f 84 ?? ?? ?? ?? 45 33 c9 45 33 c0 8b d6 48 8b cb ff 15 ?? ?? ?? ?? 83 64 24 30 00 4c 8d 4c 24 30 44 8b 47 04 48 8b d5 48 83 64 24 20 00 48 8b cb ff 15}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

