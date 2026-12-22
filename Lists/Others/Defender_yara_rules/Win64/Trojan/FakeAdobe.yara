rule Trojan_Win64_FakeAdobe_2147985015_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/FakeAdobe!atmn"
        threat_id = "2147985015"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "FakeAdobe"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Adobe Acrobat Update" wide //weight: 3
        $x_3_2 = "AdobeUpdate.exe" wide //weight: 3
        $x_3_3 = "mshta.pdb" ascii //weight: 3
        $x_3_4 = "RunHTMLApplication" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

