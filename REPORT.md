Title :
Sandbox Escape via Chained Metadata Corruption and Pointer Underflow

Description/Impact
Executive Summary :
This report details a three-stage exploit chain in the Hermes engine that results in a complete escape from the JavaScript sandbox. By leveraging a re-entrancy vulnerability to corrupt internal VM metadata, the execution flow is redirected to native process memory.
~The Exploit Phases:
-Phase 1 (Corruption): Triggers a Use-After-Free (UAF) via re-entrancy during property definition to "smear" the heap.
-Phase 2 (Hijack): Weaponizes the UAF to overwrite CodeBlock metadata, achieving a Logic Hijack and internal Control-Flow redirection.
-Phase 3 (Escape): Uses corrupted offsets to trigger an unsigned integer wrap-around, forcing the Interpreter to fetch and "execute" instructions from the Native Process Stack.

-Phase 1: Memory Smearing via Re-entrancy
The vulnerability exists because casePutByVal (and the underlying JSObject::putComputed) does not sufficiently protect against heap reorganization during property key conversion. When maliciousKey.toString() is invoked, it triggers arbitrary JavaScript execution.
If this execution causes the target object to transition from 'Fixed Ancestry' to 'Dictionary Mode' or triggers a Garbage Collection (GC) cycle, the internal pointers to the object's property storage are invalidated. However, the engine continues to use a stale raw pointer to perform the write after the re-entrant call returns. This creates a Use-After-Free condition where the POISON value is 'smeared' across the heap, potentially overwriting adjacent CodeBlock or ArrayStorage metadata.
#source code snippet from hermes/lib/VM
/Interpreter.cpp :
CASE(PutByValLoose)
CASE(PutByValStrict) {
CAPTURE_IP_ASSIGN(
ExecutionStatus status, casePutByVal(runtime, frameRegs, ip)); // <--- The Slow Path
if (LLVM_UNLIKELY(status == ExecutionStatus::EXCEPTION))
goto exception;
gcScope.flushToSmallCount(KEEP_HANDLES);
ip = NEXTINST(PutByValLoose);
DISPATCH;
}
While the Phase1_Reentrancy_PoC.js script targets array lengths for demonstration, the GDB logs provided show the same vulnerability corrupting hermes::vm::CodeBlock metadata, which leads directly to the Control-Flow Hijack demonstrated in Phase 2.

-Phase 2 Summary: Logic Hijack & Control-Flow Takeover
Overview:
In this phase, we weaponize the Use-After-Free (UAF) primitive from Phase 1 to achieve Control-Flow Hijack. By grooming the heap with Int32Array objects and function closures (as seen in Phase2_LogicHijack_PoC.js), we ensure the "smeared" stale pointer lands on a hermes::vm::CodeBlock object.
Technical Execution:
As defined in CodeBlock.h, the bytecode_ pointer resides at Offset 16. By overwriting this specific offset, we redirect the Interpreter’s instruction fetching mechanism.
Evidence of Success: The console output in your logs confirms the hijack: a victim function that should have returned its index instead executed our payload logic and returned 1337.
GDB Analysis: Note the provided Phase 2 GDB screenshots.
#Vulnerable Code Logic :
// From CodeBlock.h
bool contains(const inst::Inst *inst) const {
// Corruption of begin() (bytecode_) and end() (header)
// causes this native bounds check to fault.
return begin() <= reinterpret_cast<const uint8_t *>(inst) &&
reinterpret_cast<const uint8_t *>(inst) < end();
}
PoC File: Phase2_LogicHijack_PoC.js (Demonstrates the heap groom and successful 1337 return).

-Phase 3 Summary: Native Sandbox Escape (Process Space Entry)
~Overview:
Phase 3 demonstrates the final escalation: forcing the Hermes Interpreter to fetch instructions from native process memory (Stack/Data segments). This is achieved by weaponizing a pointer underflow/wrap-around within the BCProvider logic.
~The Mechanism:
The Hermes VM resolves bytecode locations by adding a function's offset to a base buffer pointer (bufferPtr_). By exploiting the metadata corruption from Phase 2, we can provide a "Large Header" with a malicious, massive offset (e.g., 0xFFFFFFFF). This triggers an unsigned integer wrap-around.
~Evidence of Escape: In the attached Phase 3 GDB screenshots, look at the RDI register. It holds the address 0x7fffffffcdc0. On Linux, this prefix confirms the pointer has escaped the JS Heap and is now pointing directly into the Native Process Stack.
~The Crash: The crash occurs in hermes::vm::...::isCleared() because the Interpreter is attempting to validate a "JS Value" that is actually raw data from the host's stack.
~Vulnerable Code Logic from BCProvider.h :
const uint8_t *getBytecode(uint32_t functionID) const override {
// VULNERABILITY: The engine trusts the offset from getFunctionHeader()
// without validating if (bufferPtr_ + offset) stays within the
// bounds of the allocated bytecode buffer.
return bufferPtr_ + getFunctionHeader(functionID).getOffset();
}
#PoC File: Phase3_SandboxEscape_PoC.js (Triggers the wrap-around via the Large Header spoof).

Critical / Sandbox Escape. The vulnerability allows an attacker to bypass all JavaScript isolation guarantees. By forcing the Interpreter to interact with native memory segments (Stack/Data), an attacker can leak sensitive pointers to bypass ASLR and prepare the environment for arbitrary native code execution (RCE).
Repro Steps
Users: N/A (Local execution on the Hermes VM)

Environment: Hermes CLI built from source (latest master branch). The vulnerability is independent of specific user accounts and exists within the memory management of the Virtual Machine.

Browser: N/A (Relevant to Hermes CLI and React Native environments)

OS: Linux (Tested on Ubuntu/Debian). The pointer underflow behavior targets the standard Linux process memory map.

-Pre-Reproduction Notes :
#Build Environment: PoCs must be run on a standard Hermes build with Sanitizers (ASAN) disabled. The exploit relies on precise heap reorganization that sanitizers will disrupt.
#Process Stability: The while loops in Phase 1 and Phase 3 are implemented to prevent the process from terminating prematurely. These loops allow the engine to "catch" the stale pointers and stabilize the heap long enough to achieve the metadata corruption and subsequent native stack escape.

1. Build the Hermes CLI from the latest source.

2. Run hermes Phase1_Reentrancy_PoC.js to trigger the initial heap corruption and metadata "smearing."

3. Run hermes Phase2_LogicHijack_PoC.js. Observe the console output: [+] Function 1337 returned: 1337, confirming Control-Flow Hijack.

4. Run the final stage in GDB: gdb --args hermes Phase3_SandboxEscape_PoC.js.

5. Upon the crash, execute i r in GDB. Observe that the RDI register points to 0x7ffff..., confirming a successful Native Stack Escape (as shown in Screenshot Phase3 0.png).
