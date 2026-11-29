// Synthetic example: no production system or real customer information.
namespace WarehouseSimulation;

public enum TaskState { Created, Ready, Running, Completed, Failed }

public static class TaskTransitions
{
    public static bool CanMove(TaskState current, TaskState next) => (current, next) switch
    {
        (TaskState.Created, TaskState.Ready) => true,
        (TaskState.Ready, TaskState.Running) => true,
        (TaskState.Running, TaskState.Completed) => true,
        (TaskState.Running, TaskState.Failed) => true,
        (TaskState.Failed, TaskState.Ready) => true,
        _ => false
    };
}
