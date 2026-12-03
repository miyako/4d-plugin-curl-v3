//%attributes = {}
// Shows ALERT with a series of strings, one variant at a time.
// ALERT needs a window: run this method from the GUI (not headless).
// Case 1 is the string from the report; cases 2-6 are controls that remove
// one property at a time. Note what each dialog shows.

var $cases : Collection
var $case : Object

$cases:=[]
$cases.push({name: "1 original"; text: "<stdio> -> <stdio>: 720651 -> 450123 bytes (-37.5%)\\n"})
$cases.push({name: "2 no angle brackets"; text: "stdio -> stdio: 720651 -> 450123 bytes (-37.5%)\\n"})
$cases.push({name: "3 angle brackets only"; text: "<stdio> <stdio>"})
$cases.push({name: "4 arrow only"; text: "stdio -> stdio"})
$cases.push({name: "5 percent only"; text: "720651 -> 450123 bytes (-37.5%)"})
$cases.push({name: "6 no backslash"; text: "<stdio> -> <stdio>: 720651 -> 450123 bytes (-37.5%)"})

For each ($case; $cases)
	ALERT("Next: case "+$case.name)  // marker only, does not contain the test string
	ALERT($case.text)
End for each
