#!/usr/bin/env python3
# Author: Dominic Chell (dominic@mdsec.co.uk)
"""
Nighthawk Triage Script

Automatically runs comprehensive triage on every new agent including:
- Directory listings (Program Files, drivers)
- Process enumeration
- Application listing
- Domain information collection via BOF
- AI-powered analysis of collected data
"""

import asyncio
import argparse
import json
import aiohttp

try:
    import nighthawk_api as nh
except ModuleNotFoundError:
    exit('Install the Nighthawk Python API client with: pip install . --break-system-packages')

# Configuration constants
SKIP_PROCESSES = [
    'winlogon.exe', 'csrss.exe', 'services.exe', 'lsass.exe', 'System',
    'svchost.exe', 'backgroundTaskHost.exe', 'RuntimeBroker.exe',
    'SearchFilterHost.exe', 'SearchProtocolHost.exe', 'TrustedInstaller.exe',
    'TiWorker.exe'
]

TRIAGE_DIRECTORIES = [
    "c:\\Program Files\\",
    "c:\\Program Files (x86)\\",
    "c:\\windows\\system32\\drivers\\",
    "c:\\windows\\sysnative\\drivers\\"
]

BOF_PATH = "c:\\temp\\Domaininfo.x64.o"

# Global state
known_agents = []
triage_data = {}


def init_triage_data(client_id):
    """Initialize triage data structure for a client"""
    if client_id not in triage_data:
        triage_data[client_id] = {
            'directories': {},
            'processes': [],
            'domain_info': None,
            'applications': [],
            'completed': False
        }


def create_ls_callback(client_id, api):
    """Create directory listing callback for a specific client"""
    async def ls_callback(notification, push_client, api_param):
        try:
            cr = notification['CommandResponse']
            init_triage_data(client_id)

            path = cr['Path']
            files = [f['FileName'] for f in cr['FileListingEntries']]
            triage_data[client_id]['directories'][path] = files

            print(f"Directory listing for {path}: {len(files)} items")
            await check_triage_completion(client_id, api)

        except Exception as e:
            print(f"Error in directory listing callback: {e}")

    return ls_callback


def create_ps_callback(client_id, api):
    """Create process listing callback for a specific client"""
    async def ps_callback(notification, push_client, api_param):
        try:
            cr = notification['CommandResponse']
            init_triage_data(client_id)

            processes = []
            for process in cr['Processes']:
                if process['ImageName'] not in SKIP_PROCESSES:
                    if process['ImagePath']:
                        processes.append(f"{process['ImagePath']} ({process['ProcessId']})")
                    else:
                        processes.append(f"{process['ImageName']} ({process['ProcessId']})")

            triage_data[client_id]['processes'] = processes
            print(f"Process listing: {len(processes)} non-system processes")
            await check_triage_completion(client_id, api)

        except Exception as e:
            print(f"Error in process listing callback: {e}")

    return ps_callback


def create_applist_callback(client_id, api):
    """Create application listing callback for a specific client"""
    async def applist_callback(notification, push_client, api_param):
        try:
            cr = notification['CommandResponse']
            init_triage_data(client_id)

            if 'Applications' in cr:
                applications = []
                for app in cr['Applications']:
                    name = app.get('DisplayName', 'Unknown')
                    version = app.get('DisplayVersion', 'Unknown Version')
                    applications.append(f"{name} ({version})")
                triage_data[client_id]['applications'] = applications
                print(f"Application list: {len(applications)} applications")
            else:
                # Fallback to raw output
                app_output = cr.get('Output', '')
                triage_data[client_id]['applications'] = [app_output]
                print(f"Application data: {len(app_output)} characters")

            await check_triage_completion(client_id, api)

        except Exception as e:
            print(f"Error in application listing callback: {e}")

    return applist_callback


def create_bof_callback(client_id, api):
    """Create BOF execution callback for a specific client"""
    async def bof_callback(notification, push_client, api_param):
        try:
            cr = notification['CommandResponse']
            init_triage_data(client_id)

            # BOF results are in ExecutionResult.Outputs array with base64-encoded buffers
            if 'ExecutionResult' in cr and 'Outputs' in cr['ExecutionResult']:
                outputs = cr['ExecutionResult']['Outputs']
                if outputs and len(outputs) > 0:
                    # Decode the base64 buffer
                    import base64
                    buffer_b64 = outputs[0]['buffer']
                    decoded_bytes = base64.b64decode(buffer_b64)
                    bof_output = decoded_bytes.decode('utf-8', errors='ignore')
                else:
                    bof_output = "No BOF output received"
            else:
                bof_output = "BOF execution result format unexpected"

            triage_data[client_id]['domain_info'] = bof_output
            #print(f"Domain info collected: {len(bof_output)} characters")
            await check_triage_completion(client_id, api)

        except Exception as e:
            print(f"Error in BOF callback: {e}")

    return bof_callback


async def check_triage_completion(client_id, api):
    """Check if all triage commands have completed for an agent"""
    if client_id not in triage_data:
        return

    data = triage_data[client_id]

    # Skip if already completed
    if data.get('completed', False):
        return

    # Verify all expected data is collected
    has_all_dirs = all(dir_path in data['directories'] for dir_path in TRIAGE_DIRECTORIES)
    has_processes = len(data['processes']) > 0
    has_domain_info = data['domain_info'] is not None
    has_applications = len(data['applications']) > 0

    if has_all_dirs and has_processes and has_domain_info and has_applications:
        # Mark as completed to prevent duplicate processing
        data['completed'] = True

        print(f"\n=== Triage Complete for Agent {client_id} ===")
        print(f"Collected: {len(data['directories'])} directories, "
              f"{len(data['processes'])} processes, "
              f"{len(data['applications'])} applications, "
              f"and domain information")

        # Perform AI analysis if configured
        await perform_ai_analysis(client_id, data, api)


async def perform_ai_analysis(client_id, data, api):
    """Perform AI analysis of triage data"""
    openwebui_url = getattr(api, '_openwebui_url', None)

    if openwebui_url:
        print("Sending data to OpenWebUI for AI analysis...")

        openwebui_key = getattr(api, '_openwebui_key', None)
        model = getattr(api, '_model', 'llama3.1:latest')
        verify_ssl = getattr(api, '_openwebui_verify_ssl', True)

        analysis = await send_to_openwebui(data, openwebui_url, model, openwebui_key, verify_ssl)

        if analysis:
            print(f"\n=== AI Analysis - Agent {client_id} ===")
            # Clean up the analysis output - remove markdown formatting and extra whitespace
            clean_analysis = analysis.replace("**", "").replace("##", "").strip()
            # Split into lines and remove empty lines
            lines = [line.strip() for line in clean_analysis.split('\n') if line.strip()]
            # Join with single newlines for cleaner output
            print('\n'.join(lines))
            print()
        else:
            print("Failed to get AI analysis")
    else:
        print("OpenWebUI URL not provided - skipping AI analysis")
        print(f"Raw triage data: {json.dumps(data, indent=2)}")


async def send_to_openwebui(data, openwebui_url, model="llama3.1:latest", api_key=None, verify_ssl=True):
    """Send triage data to OpenWebUI for AI analysis"""
    prompt = f"""Analyze this system data and provide a brief summary focusing on:

1. Security Products: Identify any antivirus, EDR, security tools, or defensive software that are installed
2. Third Party Software: List notable applications, development tools, and installed programs

You're not looking for malware or vulnerabilities, simply summarising the host.

Information about the domain is also provided, summarise this.

Triage Data:
{json.dumps(data, indent=2)}

Provide a short 1-2 paragraph summary. Focus primarily on security products and interesting third-party software. Summarise information about the domain."""

    payload = {
        "model": model,
        "messages": [
            {
                "role": "system",
                "content": "You are an offensive security engineer conducting reconnaissance. Focus on identifying security products and notable third-party software. Provide a clean, concise summary without formatting."
            },
            {
                "role": "user",
                "content": prompt
            }
        ],
        "max_tokens": 1000,
        "temperature": 0.7,
        "stream": False
    }

    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    try:
        ssl_context = None if verify_ssl else False
        connector = aiohttp.TCPConnector(ssl=ssl_context)
        timeout = aiohttp.ClientTimeout(total=120)

        async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
            base_url = openwebui_url.rstrip('/')
            full_url = f"{base_url}/api/chat/completions"

            print(f"Calling OpenWebUI at: {full_url}")
            print(f"Using model: {model}")
            print(f"SSL verification: {verify_ssl}")

            async with session.post(full_url, json=payload, headers=headers) as response:
                if response.status == 200:
                    result = await response.json()

                    if 'choices' in result and len(result['choices']) > 0:
                        first_choice = result['choices'][0]
                        if 'message' in first_choice and 'content' in first_choice['message']:
                            return first_choice['message']['content']
                        else:
                            print(f"Unexpected choice format: {first_choice}")
                            return None
                    else:
                        print(f"Unexpected response format: {result}")
                        return None
                else:
                    error_text = await response.text()
                    print(f"Error calling OpenWebUI API: {response.status}")
                    print(f"Error details: {error_text}")

                    if response.status == 400 and "Model not found" in error_text:
                        print(f"Model '{model}' not found. Check available models in OpenWebUI.")

                    return None

    except Exception as e:
        print(f"Exception calling OpenWebUI API: {e}")
        return None



async def execute_triage_commands(client_id, api):
    """Execute all triage commands for a new agent"""
    print(f"New Agent: {client_id}. Running triage...")

    # Create callbacks
    ls_callback = create_ls_callback(client_id, api)
    ps_callback = create_ps_callback(client_id, api)
    applist_callback = create_applist_callback(client_id, api)
    bof_callback = create_bof_callback(client_id, api)

    # Execute triage commands
    for directory in TRIAGE_DIRECTORIES:
        await api.ls(directory, client_id=client_id, callback=ls_callback)

    await api.ps(False, True, SKIP_PROCESSES, client_id=client_id, callback=ps_callback)
    await api.applist(client_id=client_id, callback=applist_callback)

    # Execute BOF for domain information
    await execute_domain_bof(client_id, api, bof_callback)


async def execute_domain_bof(client_id, api, callback):
    """Execute the domain information BOF"""
    try:
        # Read the BOF file
        with open(BOF_PATH, 'rb') as f:
            bof_data = f.read()

        # Execute BOF with no parameters
        packer = nh.Packer()
        packed_arguments = packer.getbuffer()

        await api.execute_bof(
            object_file_name="Domaininfo.x64.o",
            object_file_data=bof_data,
            parameter_blob=packed_arguments,
            entrypoint_name="go",
            enable_opsec=True,
            callback_file_data_chunk_size=0,
            run_async=False,
            mask_apis="",
            client_id=client_id,
            callback=callback
        )

    except FileNotFoundError:
        print(f"BOF file not found: {BOF_PATH}")
        # Still mark domain_info as collected to prevent blocking triage completion
        init_triage_data(client_id)
        triage_data[client_id]['domain_info'] = "BOF file not found"
        await check_triage_completion(client_id, api)
    except Exception as e:
        print(f"Error executing BOF: {e}")
        # Still mark domain_info as collected to prevent blocking triage completion
        init_triage_data(client_id)
        triage_data[client_id]['domain_info'] = f"BOF execution failed: {e}"
        await check_triage_completion(client_id, api)


async def new_agent_notification_received(notification, push_client, api):
    """Handle new agent notifications"""
    global known_agents

    client_id = notification['ClientId']
    if client_id not in known_agents:
        known_agents.append(client_id)
        await execute_triage_commands(client_id, api)


async def quit_on_user_input(push_client, api):
    """Handle user input to quit the application"""
    print("Type 'q' and enter to finish")
    while push_client.is_connected():
        user_input = await asyncio.to_thread(input)
        if user_input.lower() == 'q':
            await push_client.disconnect()
            await api.disconnect()


async def run_new_agents(api):
    """Main loop to handle new agents"""
    global known_agents

    push_client = nh.PushClient(api=api)

    async def notification_wrapper(notification, push_client):
        return await new_agent_notification_received(notification, push_client, api)

    # Get existing agents
    agents = await api.agent_list()
    agents = api.get_result_or_raise(agents)
    known_agents = [agent['clientId'] for agent in agents]

    # Register for agent notifications
    await push_client.register(
        nh.notification_types['AgentUpdateNotification'],
        notification_wrapper
    )

    connect_task = await push_client.connect()

    # Run until user quits
    await asyncio.gather(
        connect_task,
        quit_on_user_input(push_client, api)
    )


def setup_argument_parser():
    """Setup command line argument parser"""
    parser = argparse.ArgumentParser(
        description='Automatically run triage on every new agent with AI analysis'
    )

    parser.add_argument('-s', '--server',
                       help='API server host, with schema and port',
                       required=True)
    parser.add_argument('-u', '--username',
                       help='Username',
                       required=True)
    parser.add_argument('-p', '--password',
                       help='Password',
                       required=True)
    parser.add_argument('--ignore-ssl',
                       help='Ignore SSL certificates',
                       default=False,
                       action='store_true')
    parser.add_argument('--openwebui-url',
                       help='OpenWebUI server URL (e.g., http://localhost:3000)',
                       default=None)
    parser.add_argument('--openwebui-key',
                       help='OpenWebUI API key (optional)',
                       default=None)
    parser.add_argument('--openwebui-ignore-ssl',
                       help='Ignore SSL certificates for OpenWebUI',
                       default=False,
                       action='store_true')
    parser.add_argument('--model',
                       help='AI model to use for analysis',
                       default='llama3.1:latest')

    return parser


async def main():
    """Main application entry point"""
    parser = setup_argument_parser()
    args = parser.parse_args()

    # Create API instance
    api = nh.Api(domain=args.server, verify_ssl=not args.ignore_ssl)

    # Store OpenWebUI settings for access in callbacks
    api._openwebui_url = args.openwebui_url
    api._openwebui_key = args.openwebui_key
    api._openwebui_verify_ssl = not args.openwebui_ignore_ssl
    api._model = args.model

    # Authenticate
    await api.user_login(args.username, args.password)
    if not api.connected:
        print("Failed to connect to Nighthawk server")
        return

    print(f"Connected to Nighthawk server: {args.server}")
    if args.openwebui_url:
        print(f"AI analysis enabled via OpenWebUI: {args.openwebui_url}")
        print(f"Using model: {args.model}")
    else:
        print("AI analysis disabled - provide --openwebui-url to enable")

    try:
        await run_new_agents(api)
    finally:
        await api.user_logout()


if __name__ == '__main__':
    asyncio.run(main())