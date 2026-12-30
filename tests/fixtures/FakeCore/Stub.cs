namespace Latino.Core.Types;

[AttributeUsage(AttributeTargets.Method)]
public class LatinoExtensionAttribute : Attribute
{
    public string FunctionName { get; }
    public string Help { get; set; } = "";
    public string Args { get; set; } = "";
    public string Returns { get; set; } = "nulo";

    public LatinoExtensionAttribute(string functionName)
    {
        FunctionName = functionName;
    }
}

public abstract class LatinoObject
{
}

public class LatinoBoolean : LatinoObject
{
    public bool Value { get; }
    public LatinoBoolean(bool value) => Value = value;
}

public class LatinoString : LatinoObject
{
    public string Value { get; }
    public LatinoString(string value) => Value = value;
}
