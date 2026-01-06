using System;

namespace MemoryGlass
{
    /// <summary>
    /// Represents information about a loaded module.
    /// </summary>
    public class ModuleInformation
    {
        public string Name { get; set; }
        public string FullPath { get; set; }
        public IntPtr Address { get; set; }
        public int Size { get; set; }

        public ModuleInformation(string name, string fullPath, IntPtr address, int size)
        {
            Name = name;
            FullPath = fullPath;
            Address = address;
            Size = size;
        }
    }

    /// <summary>
    /// Represents a file stored in memory.
    /// </summary>
    public class MemFile
    {
        public string Filename { get; set; }
        public byte[] Content { get; set; }

        public MemFile(string filename, byte[] content)
        {
            Filename = filename;
            Content = content;
        }
    }
}