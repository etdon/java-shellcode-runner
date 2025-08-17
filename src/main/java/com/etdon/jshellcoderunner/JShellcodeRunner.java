package com.etdon.jshellcoderunner;

import com.etdon.commons.di.ServiceProvider;
import com.etdon.jbinder.SymbolLookupCache;
import com.etdon.jbinder.function.NativeCaller;
import com.etdon.winj.common.NativeContext;
import com.etdon.winj.constant.Library;
import com.etdon.winj.facade.WindowsAPI;
import com.etdon.winj.facade.hack.execute.ShellcodeHelper;
import com.etdon.winj.facade.hack.execute.ShellcodeRunner;
import com.etdon.winj.facade.op.Shellcode;
import com.etdon.winj.facade.op.register.Register64;
import com.etdon.winj.marshal.tstring.StringMarshal;
import com.etdon.winj.marshal.tstring.StringMarshalContext;
import com.etdon.winj.marshal.tstring.XorStringMarshalStrategy;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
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
                                    .xor(Register64.RCX.addressor(), Register64.RCX)
                                    .mul(Register64.RCX.addressor())
                                    .push(Register64.RAX)
                                    .mov(Register64.RAX,
                                            ByteBuffer.wrap(
                                                    StringMarshal.getInstance().marshal("calc.exe",
                                                            StringMarshalContext.builder()
                                                                    .strategy(XorStringMarshalStrategy.withKey(0xFF))
                                                                    .build()
                                                    )
                                            ).order(ByteOrder.LITTLE_ENDIAN).getLong())
                                    .not(Register64.RAX.addressor())
                                    .push(Register64.RAX)
                                    .mov(Register64.RCX.addressor(), Register64.RSP)
                                    .inc(Register64.RDX.addressor())
                                    .mov(Register64.R12, shellcodeHelper.getFunctionAddress(Library.KERNEL_32, "WinExec"))
                                    .sub(Register64.RSP.addressor(), (byte) 0x20)
                                    .call(Register64.R12.addressor())
                                    .xor(Register64.RCX.addressor(), Register64.RCX)
                                    .mov(Register64.R13, shellcodeHelper.getFunctionAddress(Library.KERNEL_32, "ExitProcess"))
                                    .call(Register64.R13.addressor())
                                    .build()
                                    .export()
                    ));
        } catch (final Throwable ex) {
            throw new RuntimeException(ex);
        }

    }

}
