using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;

namespace MemoryGlass
{
    /// <summary>
    /// Provides functionality for creating Windows minidump files from process memory.
    /// </summary>
    internal static class MinidumpWriter
    {
        #region Constants

        // Minidump stream type identifiers
        private const uint STREAM_TYPE_MODULE_LIST = 4;
        private const uint STREAM_TYPE_SYSTEM_INFO = 7;
        private const uint STREAM_TYPE_MEMORY64_LIST = 9;

        // Minidump file format constants
        private const uint MINIDUMP_SIGNATURE = 0x504d444d; // "MDMP"
        private const ushort MINIDUMP_VERSION = 0xa793;
        private const ushort NUMBER_OF_STREAMS = 3;
        private const uint STREAM_DIRECTORY_RVA = 0x20;
        private const uint SYSTEM_INFO_LOCATION = 0x44;
        private const uint MODULE_LIST_LOCATION = 0x7c;

        // Structure sizes and padding
        private const int MODULE_INFO_SIZE = 108;
        private const int SYSTEM_INFO_STREAM_SIZE = 56;
        private const int MEMORY64_LIST_HEADER_SIZE = 16;
        private const int MEMORY64_INFO_SIZE = 16;
        private const int PADDING_SIZE = 4;
        private const int UNICODE_LENGTH_SIZE = 4;

        // Processor architecture
        private const ushort PROCESSOR_ARCHITECTURE_AMD64 = 0x9;

        #endregion

        #region P/Invoke

        [DllImport("ntdll.dll", SetLastError = true)]
        private static extern uint RtlGetVersion(ref NativeMethods.OSVERSIONINFOEX lpVersionInformation);

        #endregion

        #region Public Methods

        /// <summary>
        /// Creates a minidump file containing process memory information.
        /// </summary>
        /// <param name="moduleInformationList">List of loaded modules</param>
        /// <param name="memory64InfoList">List of memory regions</param>
        /// <param name="memoryRegionsData">Raw memory region data</param>
        /// <param name="outputFilePath">Path to the output dump file</param>
        public static void CreateMinidump(
            List<ModuleInformation> moduleInformationList,
            List<NativeMethods.Memory64Info> memory64InfoList,
            byte[] memoryRegionsData,
            string outputFilePath)
        {
            if (moduleInformationList == null)
                throw new ArgumentNullException(nameof(moduleInformationList));
            if (memory64InfoList == null)
                throw new ArgumentNullException(nameof(memory64InfoList));
            if (memoryRegionsData == null)
                throw new ArgumentNullException(nameof(memoryRegionsData));
            if (string.IsNullOrWhiteSpace(outputFilePath))
                throw new ArgumentException("Output file path cannot be empty", nameof(outputFilePath));

            // Remove modules with empty names
            moduleInformationList.RemoveAll(m => string.IsNullOrEmpty(m.Name));
            Console.WriteLine($"[+] Total number of modules: {moduleInformationList.Count}");

            // Build minidump components
            NativeMethods.MinidumpHeader header = BuildMinidumpHeader();
            uint moduleListSize = CalculateModuleListSize(moduleInformationList);
            uint memory64ListOffset = MODULE_LIST_LOCATION + moduleListSize;

            NativeMethods.MinidumpStreamDirectoryEntry[] streamDirectory = BuildStreamDirectory(
                moduleListSize,
                memory64ListOffset,
                memory64InfoList.Count);

            NativeMethods.SystemInfoStream systemInfo = BuildSystemInfoStream();

            byte[] moduleListData = BuildModuleListData(moduleInformationList);
            byte[] memory64ListData = BuildMemory64ListData(memory64InfoList, memory64ListOffset);

            // Assemble complete minidump file
            byte[] minidumpFile = AssembleMinidumpFile(
                header,
                streamDirectory,
                systemInfo,
                moduleListData,
                memory64ListData,
                memoryRegionsData);

            // Write to file
            WriteMinidumpToFile(minidumpFile, outputFilePath);
        }

        #endregion

        #region Private Helper Methods - Minidump Components

        /// <summary>
        /// Builds the minidump file header.
        /// </summary>
        private static NativeMethods.MinidumpHeader BuildMinidumpHeader()
        {
            return new NativeMethods.MinidumpHeader
            {
                Signature = MINIDUMP_SIGNATURE,
                Version = MINIDUMP_VERSION,
                NumberOfStreams = NUMBER_OF_STREAMS,
                StreamDirectoryRva = STREAM_DIRECTORY_RVA,
                CheckSum = 0,
                TimeDateStamp = IntPtr.Zero
            };
        }

        /// <summary>
        /// Builds the stream directory entries.
        /// </summary>
        private static NativeMethods.MinidumpStreamDirectoryEntry[] BuildStreamDirectory(
            uint moduleListSize,
            uint memory64ListOffset,
            int memory64Count)
        {
            return new[]
            {
                // Module List Stream
                new NativeMethods.MinidumpStreamDirectoryEntry
                {
                    StreamType = STREAM_TYPE_MODULE_LIST,
                    Size = moduleListSize,
                    Location = MODULE_LIST_LOCATION
                },
                // System Info Stream
                new NativeMethods.MinidumpStreamDirectoryEntry
                {
                    StreamType = STREAM_TYPE_SYSTEM_INFO,
                    Size = SYSTEM_INFO_STREAM_SIZE,
                    Location = SYSTEM_INFO_LOCATION
                },
                // Memory64 List Stream
                new NativeMethods.MinidumpStreamDirectoryEntry
                {
                    StreamType = STREAM_TYPE_MEMORY64_LIST,
                    Size = (uint)(MEMORY64_LIST_HEADER_SIZE + MEMORY64_INFO_SIZE * memory64Count),
                    Location = memory64ListOffset
                }
            };
        }

        /// <summary>
        /// Builds the system information stream.
        /// </summary>
        private static NativeMethods.SystemInfoStream BuildSystemInfoStream()
        {
            NativeMethods.OSVERSIONINFOEX osVersionInfo = GetOSVersion();

            return new NativeMethods.SystemInfoStream
            {
                ProcessorArchitecture = PROCESSOR_ARCHITECTURE_AMD64,
                ProcessorLevel = 0,
                ProcessorRevision = 0,
                NumberOfProcessors = (byte)Environment.ProcessorCount,
                ProductType = osVersionInfo.wProductType,
                MajorVersion = (uint)osVersionInfo.dwMajorVersion,
                MinorVersion = (uint)osVersionInfo.dwMinorVersion,
                BuildNumber = (uint)osVersionInfo.dwBuildNumber,
                PlatformId = (uint)osVersionInfo.dwPlatformId,
                UnknownField1 = 0,
                UnknownField2 = 0,
                ProcessorFeatures = IntPtr.Zero,
                ProcessorFeatures2 = IntPtr.Zero,
                UnknownField3 = 0,
                UnknownField14 = 0,
                UnknownField15 = 0
            };
        }

        /// <summary>
        /// Builds the module list data including all module information structures.
        /// </summary>
        private static byte[] BuildModuleListData(List<ModuleInformation> moduleInformationList)
        {
            NativeMethods.ModuleListStream moduleListStream = new NativeMethods.ModuleListStream
            {
                NumberOfModules = (uint)moduleInformationList.Count
            };

            // Calculate pointer index for module names
            uint pointerIndex = MODULE_LIST_LOCATION;
            pointerIndex += (uint)Marshal.SizeOf(typeof(NativeMethods.ModuleListStream));
            pointerIndex += (uint)(MODULE_INFO_SIZE * moduleInformationList.Count);

            byte[] moduleInfoData = new byte[0];
            byte[] moduleNamesData = new byte[0];

            foreach (ModuleInformation module in moduleInformationList)
            {
                // Build module info structure
                NativeMethods.ModuleInfoStruct moduleInfo = new NativeMethods.ModuleInfoStruct
                {
                    BaseAddress = module.Address,
                    Size = (uint)module.Size,
                    UnknownField1 = 0,
                    Timestamp = 0,
                    PointerName = pointerIndex,
                    UnknownField2 = IntPtr.Zero,
                    UnknownField3 = IntPtr.Zero,
                    UnknownField4 = IntPtr.Zero,
                    UnknownField5 = IntPtr.Zero,
                    UnknownField6 = IntPtr.Zero,
                    UnknownField7 = IntPtr.Zero,
                    UnknownField8 = IntPtr.Zero,
                    UnknownField9 = IntPtr.Zero,
                    UnknownField10 = IntPtr.Zero,
                    UnknownField11 = IntPtr.Zero
                };

                byte[] moduleInfoBytes = StructureToByteArray(moduleInfo);
                Array.Resize(ref moduleInfoBytes, moduleInfoBytes.Length + PADDING_SIZE);
                moduleInfoData = ConcatenateByteArrays(moduleInfoData, moduleInfoBytes);

                // Build module name data (length-prefixed Unicode string)
                uint nameLength = (uint)(module.FullPath.Length * 2);
                byte[] nameLengthBytes = BitConverter.GetBytes(nameLength);
                byte[] nameBytes = Encoding.Unicode.GetBytes(module.FullPath);
                Array.Resize(ref nameBytes, nameBytes.Length + PADDING_SIZE);

                moduleNamesData = ConcatenateByteArrays(moduleNamesData, nameLengthBytes, nameBytes);

                pointerIndex += nameLength + UNICODE_LENGTH_SIZE + PADDING_SIZE;
            }

            return ConcatenateByteArrays(
                StructureToByteArray(moduleListStream),
                moduleInfoData,
                moduleNamesData);
        }

        /// <summary>
        /// Builds the Memory64List stream data.
        /// </summary>
        private static byte[] BuildMemory64ListData(
            List<NativeMethods.Memory64Info> memory64InfoList,
            uint memory64ListOffset)
        {
            int memoryRegionsOffset = (int)memory64ListOffset +
                                     MEMORY64_LIST_HEADER_SIZE +
                                     (MEMORY64_INFO_SIZE * memory64InfoList.Count);

            NativeMethods.Memory64ListStream memory64ListStream = new NativeMethods.Memory64ListStream
            {
                NumberOfEntries = (ulong)memory64InfoList.Count,
                MemoryRegionsBaseAddress = (uint)memoryRegionsOffset
            };

            byte[] result = StructureToByteArray(memory64ListStream);

            foreach (NativeMethods.Memory64Info memInfo in memory64InfoList)
            {
                result = ConcatenateByteArrays(result, StructureToByteArray(memInfo));
            }

            return result;
        }

        /// <summary>
        /// Assembles all minidump components into the final byte array.
        /// </summary>
        private static byte[] AssembleMinidumpFile(
            NativeMethods.MinidumpHeader header,
            NativeMethods.MinidumpStreamDirectoryEntry[] streamDirectory,
            NativeMethods.SystemInfoStream systemInfo,
            byte[] moduleListData,
            byte[] memory64ListData,
            byte[] memoryRegionsData)
        {
            byte[] headerBytes = StructureToByteArray(header);
            byte[] streamDirectoryBytes = streamDirectory
                .SelectMany(entry => StructureToByteArray(entry))
                .ToArray();
            byte[] systemInfoBytes = StructureToByteArray(systemInfo);

            return ConcatenateByteArrays(
                headerBytes,
                streamDirectoryBytes,
                systemInfoBytes,
                moduleListData,
                memory64ListData,
                memoryRegionsData);
        }

        #endregion

        #region Private Helper Methods - Utilities

        /// <summary>
        /// Calculates the total size of the module list stream.
        /// </summary>
        private static uint CalculateModuleListSize(List<ModuleInformation> moduleInformationList)
        {
            uint size = (uint)Marshal.SizeOf(typeof(NativeMethods.ModuleListStream));
            size += (uint)(MODULE_INFO_SIZE * moduleInformationList.Count);

            foreach (ModuleInformation module in moduleInformationList)
            {
                size += (uint)(module.FullPath.Length * 2) + UNICODE_LENGTH_SIZE + PADDING_SIZE;
            }

            return size;
        }

        /// <summary>
        /// Gets the Windows OS version information.
        /// </summary>
        private static NativeMethods.OSVERSIONINFOEX GetOSVersion()
        {
            NativeMethods.OSVERSIONINFOEX osVersionInfo = new NativeMethods.OSVERSIONINFOEX
            {
                dwOSVersionInfoSize = Marshal.SizeOf(typeof(NativeMethods.OSVERSIONINFOEX))
            };

            uint result = RtlGetVersion(ref osVersionInfo);
            if (result != 0)
            {
                throw new InvalidOperationException($"RtlGetVersion failed with NTSTATUS: 0x{result:X}");
            }

            return osVersionInfo;
        }

        /// <summary>
        /// Converts a structure to a byte array.
        /// </summary>
        private static byte[] StructureToByteArray<T>(T structure) where T : struct
        {
            int structSize = Marshal.SizeOf(structure);
            byte[] byteArray = new byte[structSize];
            IntPtr ptr = Marshal.AllocHGlobal(structSize);

            try
            {
                Marshal.StructureToPtr(structure, ptr, true);
                Marshal.Copy(ptr, byteArray, 0, structSize);
            }
            finally
            {
                Marshal.FreeHGlobal(ptr);
            }

            return byteArray;
        }

        /// <summary>
        /// Concatenates multiple byte arrays into a single array.
        /// </summary>
        private static byte[] ConcatenateByteArrays(params byte[][] arrays)
        {
            return arrays.SelectMany(array => array).ToArray();
        }

        /// <summary>
        /// Writes the minidump byte array to a file.
        /// </summary>
        private static void WriteMinidumpToFile(byte[] minidumpData, string filePath)
        {
            try
            {
                using (FileStream fileStream = new FileStream(filePath, FileMode.Create, FileAccess.Write))
                {
                    fileStream.Write(minidumpData, 0, minidumpData.Length);
                }

                Console.WriteLine($"[+] File {filePath} created successfully.");
            }
            catch (Exception ex)
            {
                throw new InvalidOperationException($"Failed to create minidump file: {filePath}", ex);
            }
        }

        #endregion
    }
}