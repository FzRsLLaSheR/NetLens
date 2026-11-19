"""Self-signed certificate of the fake TLS servers (generated once for NetLens; it protects nothing).

Clients that check certificates refuse it: the SNI and the TLS fingerprint are still recorded. Clients that do not
check (very common in malware) talk to the fake server and their traffic is seen decrypted.
"""
import os
import tempfile

CERT = """-----BEGIN CERTIFICATE-----
MIIDXjCCAkagAwIBAgIUTCBBYvQ82zOa1W1dc/44zzhAGiUwDQYJKoZIhvcNAQEL
BQAwMjESMBAGA1UEAwwJbG9jYWxob3N0MRwwGgYDVQQKDBNOZXRMZW5zIGZha2Ug
c2VydmVyMB4XDTI2MTExNzIyNTY1M1oXDTM2MTExNDIyNTY1M1owMjESMBAGA1UE
AwwJbG9jYWxob3N0MRwwGgYDVQQKDBNOZXRMZW5zIGZha2Ugc2VydmVyMIIBIjAN
BgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA4iEJy1srV7f65n193d2BtP/qeQwb
wQjINdYq1eZdGNWeTE5VzDJZrGO1SU+TnoLyrziwD+eFTBtcjvBYzSbj1hFzJKVM
LT26dgzexGQjjcD+b36uXA1ah9RKCdI44R5Qax/st8Fqadjz86qDpgw3bosvP4Jd
75avAblNztyX56Zul0LoA4VgA4U296zFUXvAxCl2vL/t6UWisEkC2ozTOWG6kGgm
1lrPEcEEitlyGoWih2u1paQQpBAlpK+xQirFJcXI8dCvhcXOuDwLij5ysQ7wKz52
LqFndpNJy5S0b0nHtHx/BEuY0vFY2Isc5xa3ImW8vpBliJ6eXZnuuroPiQIDAQAB
o2wwajAdBgNVHQ4EFgQUeiCIzjFJRyoxW5QETX27ts88kaAwHwYDVR0jBBgwFoAU
eiCIzjFJRyoxW5QETX27ts88kaAwDwYDVR0TAQH/BAUwAwEB/zAXBgNVHREEEDAO
gglsb2NhbGhvc3SCASowDQYJKoZIhvcNAQELBQADggEBACxXU8h7RzIa2RRzdt1W
3zGBV+QXIol/P5LC0CoVWdzgMCj3tVDgPe/Z80umPmf7RYIjd5oznCCEqYi6ykBd
w1inTi6+Ijjvfrc2UT1v4UM4dT/ULrEJWKPmzESHzbPi6/7ZM68mGPxiGlg4LGfP
xeE9imsgtx7Fx56DJ5k79rGLjWWb7skT/AjEO5w5wDUBwt8NEL+c/Bw6En08a8ty
Qn+ABETLAdRryDa2EJxRLIxBNvN2pXi2RmpzXgdgV0sGZj/d0ZI2XaYjL7Fw3D/R
9EgtdllGNPnhsctxRzPVNIEEURV9bh+SEUiwmZHN6eL7w/nXjKWGhI0nB80C3X5P
gJc=
-----END CERTIFICATE-----
"""

KEY = """-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDiIQnLWytXt/rm
fX3d3YG0/+p5DBvBCMg11irV5l0Y1Z5MTlXMMlmsY7VJT5OegvKvOLAP54VMG1yO
8FjNJuPWEXMkpUwtPbp2DN7EZCONwP5vfq5cDVqH1EoJ0jjhHlBrH+y3wWpp2PPz
qoOmDDduiy8/gl3vlq8BuU3O3Jfnpm6XQugDhWADhTb3rMVRe8DEKXa8v+3pRaKw
SQLajNM5YbqQaCbWWs8RwQSK2XIahaKHa7WlpBCkECWkr7FCKsUlxcjx0K+Fxc64
PAuKPnKxDvArPnYuoWd2k0nLlLRvSce0fH8ES5jS8VjYixznFrciZby+kGWInp5d
me66ug+JAgMBAAECggEAGA2BmDLjYlo8guXYTJAyKsmJ7ERAc4D2ottcBRKS1oBq
bR1r/ONiLHcSonCneBXfsImsGJT81cKXTtD78R5w36VNhRlcB/fn7ISj8WnhakOc
DMoBy+LTvVz0XyUQTcnGrg5gRI97PTUJheKeTDxCbSy64tuAGGsDxIAsaZOHSOl0
6zT3siYP0qHm8ODX29uzQBJCyi3dxUUSuHrWkPtk4nKIal6cgA2qs4LYXx9kzmcZ
N5e2SaBVO03nmoUsX5h3+yc2yWlXBTpSud93uRb0PADiafuDfdkMi021WpzqaynF
2mdL0pS+kmFWmffu6fisnHgOboZMfLwZELhitnmhsQKBgQD0JKoR2Ptr114uNl1T
8i8xjcQEHmwRRPUxpViosY4FeHpJD0Ezn9SipvktLztZR6SDYGnGEokAiHTXW4N/
G8G4cFz3BcBzvQ+FwHCffy6AsNqYUjkNlL1Sln72OnJ17Gw4OZTPL0FwpJRwhkhP
JM/0auKFbq3wWKLznTehWga4/QKBgQDtHGk1rg4MraZe193UbTvF1C2+QLtZynBk
NLWz9LPRsFOQBn6Tx96vsoS3AW7fgXd7YGi6wPNetagy/A+zyvAPn6l0qHNfDfXI
Imxu2be5MOVDESyTQrnfLClO5CfmASaaYWnTrcxPERj4NhxukyzZXroofbm7G53h
4Vhe+TNsfQKBgQDbWQmXqWwSctgCCwQExOWTzvvae366cUseRKEIRyYDUkAD3fnF
qQcA76WV7AaVayGqi3fc5pBCc1cOmgDltYlx7ToJEhjbo3QLxl8pXbnpE3wCOHVb
91O1nNMK5G4r9rMwPMOu9ZUE4EkhY/QZb0iLH3DPUyZhdzFIUOtHQzwg/QKBgE/6
l1pt/Xs1T7sKIV84AUN3kH5uI0PkTwjd5rRuxADk8yrPpf5/GpQ1KSL5rsZhS0Yo
fOsRjoXRzIx2DW3d9B+xAV3CPDhB4zfAtManVZt37L00m86IYV3v7XcY6oRguv60
ARhPtWyuHbgLuIdryWMA2tYxomaEqDq64i4W7MuZAoGBANKlL3NTvXsdikEd9379
/+0nBCgDxyFPwkMXJux13Eps0CCboNYAwb1R9MsekGUquTaJBSWGLlVicHD36U7n
1dAonVH+yWwd76ocSAkUHZ9b19STS6m+DnxulqSL/XDyej6lMgqLAVVivTIgco86
61mlpjUD1ZM2ByXZtCrCQGx8
-----END PRIVATE KEY-----
"""


def files() -> tuple[str, str]:
    """Writes the PEMs to a temporary folder (ssl wants file names) and returns the paths."""
    d = os.path.join(tempfile.gettempdir(), "netlens-cert")
    os.makedirs(d, exist_ok=True)
    out = []
    for name, data in (("cert.pem", CERT), ("key.pem", KEY)):
        p = os.path.join(d, name)
        with open(p, "w") as fh:
            fh.write(data)
        out.append(p)
    return out[0], out[1]
