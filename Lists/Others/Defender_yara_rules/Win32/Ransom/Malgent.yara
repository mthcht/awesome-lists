rule Ransom_Win32_Malgent_2147985329_0
{
    meta:
        author = "defender2yara"
        detection_name = "Ransom:Win32/Malgent!atmn"
        threat_id = "2147985329"
        type = "Ransom"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "13"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Pay us $1,000 USD in XMR (getmonero) per session key" ascii //weight: 3
        $x_3_2 = "%s\\README_DOGE_BIGBALLS.TXT" wide //weight: 3
        $x_3_3 = "loot=SessionID:%s|Key:%s|%s" ascii //weight: 3
        $x_2_4 = "SessionKeySender/1.0" wide //weight: 2
        $x_2_5 = "/c vssadmin delete shadows /all /quiet" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

