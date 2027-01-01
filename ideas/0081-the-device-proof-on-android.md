# IDEA-0081: The proof of the device ID on Android

- Status: New
- Date: 2027-01-01
- Related ADRs: ADR-0105 (the external gatekeeper: the proof of the device ID, R-13 of IDEA-0079)

## Idea

The Android app signs the statement of the device ID for another system (R-13 of IDEA-0079), as `magrathea device
prove` does on Linux, macOS, Windows and BSD: with the device key and its own purpose, after a consent of the user
(the lock of the phone).

## Reason

A device management system on an Android phone must link its device to the Magrathea device, else it can not send a
verdict for the phone.

## Notes

- The owner decided on 2027-01-01 (question 666) that release 0.60 has the proof without Android.
- The statement, the verifier `pkg/deviceproof` and the statements of the voters for the device key are the ones of
  plan 79; only the app and the Go core of the app (`mobile/`) change.
