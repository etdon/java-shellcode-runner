package com.etdon.jshellcoderunner;

import com.etdon.commons.di.ServiceProvider;
import com.etdon.jbinder.SymbolLookupCache;
import com.etdon.jbinder.function.NativeCaller;
import com.etdon.winj.common.NativeContext;
import com.etdon.winj.constant.Library;
import com.etdon.winj.facade.WindowsAPI;
import com.etdon.winj.facade.hack.execute.Shellcode;
import com.etdon.winj.facade.hack.execute.ShellcodeHelper;
import com.etdon.winj.facade.hack.execute.ShellcodeRunner;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.util.Optional;

public class JShellcodeRunner {

    public static void main(final String[] args) {

        byte[] shellcode = null;
        switch (args.length) {
            case 0 -> {
                // Execute default shellcode (run calc.exe).
            }
            case 1 -> {
                final char[] input = args[0].toCharArray();
                shellcode = new byte[input.length / 4];
                final char[] buffer = new char[2];
                for (int i = 0; i < input.length; i += 4) {
                    if (input[i] != '\\')
                        throw new RuntimeException("Failed to parse input, invalid char at offset " + i);
                    buffer[0] = input[i + 2];
                    buffer[1] = input[i + 3];
                    shellcode[i / 4] = (byte) Integer.parseInt(new String(buffer), 16);
                }
            }
            default -> {
                System.out.println("Illegal argument length, either provide the shellcode as the first parameter or nothing to execute the default shellcode.");
                System.exit(87);
            }
        }

        try (final Arena arena = Arena.ofConfined()) {
            final WindowsAPI windowsAPI = WindowsAPI.of(arena);
            final ServiceProvider serviceProvider = windowsAPI.getServiceProvider();
            final NativeCaller nativeCaller = serviceProvider.getOrThrow(NativeCaller.class);
            final SymbolLookupCache symbolLookupCache = serviceProvider.getOrThrow(SymbolLookupCache.class);
            final NativeContext nativeContext = NativeContext.of(arena, nativeCaller);
            final ShellcodeHelper shellcodeHelper = new ShellcodeHelper(symbolLookupCache);
            final ShellcodeRunner shellcodeRunner = new ShellcodeRunner(nativeContext);
            final MemorySegment runnerPointer = shellcodeRunner.allocateRunner();
            shellcodeRunner.execute(runnerPointer,
                    Optional.ofNullable(shellcode).orElse(
                            Shellcode.builder()
                                    .instructions(0x48, 0x31, 0xC9) // xor rcx,rcx
                                    .instructions(0x48, 0xF7, 0xE1) // mul rcx
                                    .instruction(0x50) // push rax
                                    .instructions(0x48, 0xB8) // movabs rax,
                                    .stringXOR("calc.exe", 0xFF) // val
                                    .instructions(0x48, 0xF7, 0xD0) // not rax
                                    .instruction(0x50) // push rax
                                    .instructions(0x48, 0x89, 0xE1) // mov rcx,rsp
                                    .instructions(0x48, 0xFF, 0xC2) // inc rdx
                                    .instructions(0x49, 0xBC) // movabs r12,
                                    .address(shellcodeHelper.getFunctionAddress(Library.KERNEL_32, "WinExec")) // val
                                    .instructions(0x48, 0x83, 0xEC, 0x20) // sub rsp,0x20
                                    .instructions(0x41, 0xFF, 0xD4) // call r12
                                    .instructions(0x48, 0x31, 0xC9) // xor rcx,rcx
                                    .instructions(0x49, 0xBD) // movabs r13,
                                    .address(shellcodeHelper.getFunctionAddress(Library.KERNEL_32, "ExitProcess")) // val
                                    .instructions(0x41, 0xFF, 0xD5) // cal r13
                                    .build()
                                    .export()
                    ));
        } catch (final Throwable ex) {
            throw new RuntimeException(ex);
        }

    }

}
