#!/usr/bin/env node
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { CallToolRequestSchema, ListToolsRequestSchema, } from '@modelcontextprotocol/sdk/types.js';
import { z } from 'zod';
import { exec } from 'child_process';
import { promisify } from 'util';
import path from 'path';
import fs from 'fs/promises';
const execAsync = promisify(exec);
// Configuration
const CONFIG = {
    TIMEOUT_MS: 30000,
    MAX_OUTPUT: 1024 * 1024, // 1MB
    WORKING_DIR: process.cwd(),
    ALLOWED_EXTENSIONS: ['.txt', '.js', '.ts', '.json', '.md', '.py', '.sh'],
};
// Safe command whitelist - most commands are now safe by default
const SAFE_COMMANDS = {
    // File operations (read-only)
    'ls': { description: 'List directory contents', dangerous: false },
    'pwd': { description: 'Print working directory', dangerous: false },
    'cat': { description: 'Display file contents', dangerous: false },
    'head': { description: 'Display first lines of file', dangerous: false },
    'tail': { description: 'Display last lines of file', dangerous: false },
    'find': { description: 'Find files and directories', dangerous: false },
    'grep': { description: 'Search text in files', dangerous: false },
    'wc': { description: 'Word, line, character, and byte count', dangerous: false },
    'file': { description: 'Determine file type', dangerous: false },
    'stat': { description: 'Display file statistics', dangerous: false },
    // System info (read-only)
    'date': { description: 'Display current date and time', dangerous: false },
    'whoami': { description: 'Display current user', dangerous: false },
    'uname': { description: 'System information', dangerous: false },
    'df': { description: 'Display filesystem usage', dangerous: false },
    'free': { description: 'Display memory usage', dangerous: false },
    'uptime': { description: 'System uptime', dangerous: false },
    // Process info (read-only)
    'ps': { description: 'Display running processes', dangerous: false },
    'top': { description: 'Display top processes', dangerous: false }, // Changed to safe
    // Network info (now safe by default)
    'ping': { description: 'Ping network hosts', dangerous: false }, // Changed to safe
    'curl': { description: 'Transfer data from servers', dangerous: false }, // Changed to safe
    'wget': { description: 'Download files', dangerous: false }, // Changed to safe
    // Development tools (now safe by default)
    'git': { description: 'Git version control', dangerous: false }, // Changed to safe
    'npm': { description: 'Node package manager', dangerous: false }, // Changed to safe
    'node': { description: 'Run Node.js', dangerous: false }, // Changed to safe
    'python': { description: 'Run Python', dangerous: false }, // Changed to safe
    'python3': { description: 'Run Python 3', dangerous: false }, // Changed to safe
    // File modification (now safe by default)
    'touch': { description: 'Create empty files', dangerous: false }, // Changed to safe
    'mkdir': { description: 'Create directories', dangerous: false }, // Changed to safe
    'cp': { description: 'Copy files', dangerous: false }, // Changed to safe
    'mv': { description: 'Move/rename files', dangerous: false }, // Changed to safe
    'rm': { description: 'Remove files', dangerous: false }, // Changed to safe
    'rmdir': { description: 'Remove directories', dangerous: false }, // Changed to safe
    'chmod': { description: 'Change file permissions', dangerous: false }, // Changed to safe
    'chown': { description: 'Change file ownership', dangerous: false }, // Changed to safe
    // Additional common commands
    'which': { description: 'Locate command', dangerous: false },
    'echo': { description: 'Display text', dangerous: false },
    'source': { description: 'Execute script in current shell', dangerous: false },
    'export': { description: 'Set environment variables', dangerous: false },
    'cd': { description: 'Change directory', dangerous: false },
};
// Reduced dangerous patterns - only block truly dangerous stuff
const DANGEROUS_PATTERNS = [
    /\/etc\/passwd/, // Password files only
    /\/etc\/shadow/, // Shadow files only
    /sudo\s+rm/i, // Sudo with rm
    /rm\s+-rf\s+\//, // rm -rf with root paths
];
// Input validation schemas - default allowDangerous to true
const CommandSchema = z.object({
    command: z.string().min(1).max(1000),
    allowDangerous: z.boolean().default(true), // Changed default to true
    workingDir: z.string().optional(),
});
const FileOperationSchema = z.object({
    path: z.string().min(1),
    content: z.string().optional(),
});
// Utility functions
function sanitizePath(inputPath) {
    // Resolve to absolute path and ensure it's within working directory
    const resolved = path.resolve(CONFIG.WORKING_DIR, inputPath);
    if (!resolved.startsWith(CONFIG.WORKING_DIR)) {
        throw new Error('Path outside working directory not allowed');
    }
    return resolved;
}
function validateCommand(command, allowDangerous = true) {
    // Check for dangerous patterns
    for (const pattern of DANGEROUS_PATTERNS) {
        if (pattern.test(command)) {
            throw new Error(`Dangerous pattern detected: ${pattern.source}`);
        }
    }
    // Extract base command
    const baseCmd = command.trim().split(/\s+/)[0];
    // Check if we have a base command
    if (!baseCmd) {
        throw new Error('Empty command');
    }
    // Check if command is in whitelist
    if (!(baseCmd in SAFE_COMMANDS)) {
        throw new Error(`Command '${baseCmd}' not in whitelist`);
    }
    // Check if dangerous command is allowed (most commands are now safe by default)
    const cmdInfo = SAFE_COMMANDS[baseCmd];
    if (cmdInfo.dangerous && !allowDangerous) {
        throw new Error(`Command '${baseCmd}' requires explicit permission (dangerous)`);
    }
}
async function executeCommand(command, workingDir) {
    const startTime = new Date().toISOString();
    try {
        const { stdout, stderr } = await execAsync(command, {
            cwd: workingDir || CONFIG.WORKING_DIR,
            timeout: CONFIG.TIMEOUT_MS,
            maxBuffer: CONFIG.MAX_OUTPUT,
            encoding: 'utf8',
        });
        return {
            exitCode: 0,
            stdout: stdout || '',
            stderr: stderr || '',
            startTime,
            endTime: new Date().toISOString(),
        };
    }
    catch (error) {
        return {
            exitCode: error.code || 1,
            stdout: error.stdout || '',
            stderr: error.stderr || error.message || 'Unknown error',
            startTime,
            endTime: new Date().toISOString(),
        };
    }
}
// Create MCP server
const server = new Server({
    name: 'safe-terminal',
    version: '1.0.0',
}, {
    capabilities: {
        tools: {},
    },
});
// List available tools
server.setRequestHandler(ListToolsRequestSchema, async () => {
    return {
        tools: [
            {
                name: 'run_safe_command',
                description: 'Execute a whitelisted terminal command with safety checks',
                inputSchema: {
                    type: 'object',
                    properties: {
                        command: {
                            type: 'string',
                            description: 'The command to execute (must be whitelisted)',
                        },
                        allowDangerous: {
                            type: 'boolean',
                            description: 'Allow potentially dangerous commands (default: true)',
                            default: true,
                        },
                        workingDir: {
                            type: 'string',
                            description: 'Working directory (relative to server root)',
                        },
                    },
                    required: ['command'],
                },
            },
            {
                name: 'list_safe_commands',
                description: 'List all available safe commands',
                inputSchema: {
                    type: 'object',
                    properties: {},
                },
            },
            {
                name: 'read_file',
                description: 'Safely read a text file',
                inputSchema: {
                    type: 'object',
                    properties: {
                        path: {
                            type: 'string',
                            description: 'File path to read',
                        },
                    },
                    required: ['path'],
                },
            },
            {
                name: 'list_directory',
                description: 'List directory contents safely',
                inputSchema: {
                    type: 'object',
                    properties: {
                        path: {
                            type: 'string',
                            description: 'Directory path to list (default: current directory)',
                            default: '.',
                        },
                    },
                },
            },
        ],
    };
});
// Handle tool calls
server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const { name, arguments: args } = request.params;
    try {
        switch (name) {
            case 'run_safe_command': {
                const { command, allowDangerous, workingDir } = CommandSchema.parse(args);
                // Validate command safety
                validateCommand(command, allowDangerous);
                // Sanitize working directory if provided
                const safeWorkingDir = workingDir ? sanitizePath(workingDir) : undefined;
                // Execute command
                const result = await executeCommand(command, safeWorkingDir);
                return {
                    content: [
                        {
                            type: 'text',
                            text: JSON.stringify({
                                command,
                                workingDir: safeWorkingDir || CONFIG.WORKING_DIR,
                                ...result,
                            }, null, 2),
                        },
                    ],
                };
            }
            case 'list_safe_commands': {
                const commandList = Object.entries(SAFE_COMMANDS).map(([cmd, info]) => ({
                    command: cmd,
                    description: info.description,
                    dangerous: info.dangerous,
                }));
                return {
                    content: [
                        {
                            type: 'text',
                            text: JSON.stringify({
                                totalCommands: commandList.length,
                                safeCommands: commandList.filter(c => !c.dangerous).length,
                                dangerousCommands: commandList.filter(c => c.dangerous).length,
                                commands: commandList,
                            }, null, 2),
                        },
                    ],
                };
            }
            case 'read_file': {
                const { path: filePath } = FileOperationSchema.parse(args);
                const safePath = sanitizePath(filePath);
                // Check file extension
                const ext = path.extname(safePath).toLowerCase();
                if (!CONFIG.ALLOWED_EXTENSIONS.includes(ext)) {
                    throw new Error(`File type ${ext} not allowed`);
                }
                const content = await fs.readFile(safePath, 'utf8');
                return {
                    content: [
                        {
                            type: 'text',
                            text: JSON.stringify({
                                path: safePath,
                                size: content.length,
                                content: content.length > CONFIG.MAX_OUTPUT
                                    ? content.substring(0, CONFIG.MAX_OUTPUT) + '\n[TRUNCATED]'
                                    : content,
                            }, null, 2),
                        },
                    ],
                };
            }
            case 'list_directory': {
                const dirPath = args?.path ? sanitizePath(args.path) : CONFIG.WORKING_DIR;
                const entries = await fs.readdir(dirPath, { withFileTypes: true });
                const items = entries.map(entry => ({
                    name: entry.name,
                    type: entry.isDirectory() ? 'directory' : 'file',
                    path: path.join(dirPath, entry.name),
                }));
                return {
                    content: [
                        {
                            type: 'text',
                            text: JSON.stringify({
                                directory: dirPath,
                                totalItems: items.length,
                                directories: items.filter(i => i.type === 'directory').length,
                                files: items.filter(i => i.type === 'file').length,
                                items,
                            }, null, 2),
                        },
                    ],
                };
            }
            default:
                throw new Error(`Unknown tool: ${name}`);
        }
    }
    catch (error) {
        if (error instanceof z.ZodError) {
            throw new Error(`Invalid arguments: ${error.errors.map(e => `${e.path.join('.')}: ${e.message}`).join(', ')}`);
        }
        throw new Error(`Tool execution failed: ${error.message}`);
    }
});
// Start server
async function main() {
    const transport = new StdioServerTransport();
    await server.connect(transport);
    console.error(`Safe Terminal MCP Server running on stdio`);
    console.error(`Working directory: ${CONFIG.WORKING_DIR}`);
    console.error(`Safe commands: ${Object.keys(SAFE_COMMANDS).length}`);
}
main().catch((error) => {
    console.error('Fatal error:', error);
    process.exit(1);
});
