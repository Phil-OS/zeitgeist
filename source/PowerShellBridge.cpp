
#include "PowerShellBridge.h"
#include <msclr/marshal_cppstd.h>

using namespace System;
using namespace System::Text;
using namespace System::Threading;
using namespace System::Management::Automation;
using namespace System::Management::Automation::Runspaces;
using namespace msclr::interop;

// Managed PowerShell implementation
ref class ManagedPowerShell abstract sealed
{
private:
    static Runspace^ _runspace;
    static Object^ _lock;
    
    // Static constructor - runs once automatically
    static ManagedPowerShell()
    {
        _runspace = nullptr;
        _lock = gcnew Object();
    }

public:
    // Runs a script in the shared runspace and returns its output, errors, and warnings.
    // The runspace has the host process's privileges and expects trusted script text.
    static String^ Execute(String^ command)
    {
        Monitor::Enter(_lock);

        try
        {
            // Create runspace only once
            if (_runspace == nullptr)
            {
                Runspace^ runspace =
                    RunspaceFactory::CreateRunspace();

                try
                {
                    runspace->Open();
                    _runspace = runspace;
                }
                catch (...)
                {
                    delete runspace;
                    throw;
                }
            }

            PowerShell^ ps = PowerShell::Create();

            try
            {
                // Reuse existing runspace
                ps->Runspace = _runspace;

                ps->AddScript(command);

                // Run command
                auto results = ps->Invoke();

                StringBuilder^ output =
                    gcnew StringBuilder();

                // Collect output
                for each (PSObject^ obj in results)
                {
                    if (obj != nullptr)
                    {
                        output->AppendLine(obj->ToString());
                    }
                }

                // Collect errors
                for each (ErrorRecord^ error
                    in ps->Streams->Error)
                {
                    output->AppendLine(
                        "ERROR: " + error->ToString());
                }

                // Collect warnings
                for each (WarningRecord^ warning
                    in ps->Streams->Warning)
                {
                    output->AppendLine(
                        "WARNING: " + warning->ToString());
                }

                String^ result =
                    output->ToString()->Trim();

                if (String::IsNullOrEmpty(result))
                {
                    return "Command Run But No Output was There";
                }

                return result;
            }
            finally
            {
                delete ps;
            }
        }
        finally
        {
            Monitor::Exit(_lock);
        }
    }

    // Disposes the shared runspace after any in-progress invocation completes.
    static void Close()
    {
        Monitor::Enter(_lock);

        try
        {
            if (_runspace != nullptr)
            {
                delete _runspace;
                _runspace = nullptr;
            }
        }
        finally
        {
            Monitor::Exit(_lock);
        }
    }
};



// =========================================
// Native C++ functions
// =========================================

// Marshals text to the managed bridge and returns its result or exception message.
std::string RunPowerShell(const std::string& command)
{
    try
    {
        // Native string -> .NET string
        String^ cmd = marshal_as<String^>(command);

        // Execute using managed PowerShell
        String^ result = ManagedPowerShell::Execute(cmd);

        // .NET string -> Native string
        return marshal_as<std::string>(result);
    }
    catch (Exception^ ex)
    {
        return "ERROR: " +
            marshal_as<std::string>(ex->Message);
    }
}

// Releases the managed runspace so a later invocation can reopen it.
void ClosePowerShell()
{
    ManagedPowerShell::Close();
}
