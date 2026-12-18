"""Build the step trace and final response returned by the crypto pipeline."""


class PipelineTrace:
    def __init__(self):
        self.steps = []

    def record_success(self, index, algorithm, operation, input_preview, output, metadata):
        self.steps.append({
            "step": index,
            "algorithm": algorithm,
            "operation": operation,
            "status": "ok",
            "input": input_preview,
            "output": output,
            "error": None,
            "metadata": metadata,
        })

    def record_failure(self, index, algorithm, operation, input_preview, error, metadata, context):
        self.steps.append({
            "step": index,
            "algorithm": algorithm,
            "operation": operation,
            "status": "error",
            "input": input_preview,
            "output": None,
            "error": error,
            "metadata": metadata,
        })
        safe_context = {key: value for key, value in context.items()
                        if key != "rsa_private_key"}
        return {
            "ok": False,
            "status": "failed",
            "result": None,
            "final_output": None,
            "failed_step": index,
            "error": error,
            "intermediate_results": self.steps,
            "steps": self.steps,
            "context": safe_context,
        }

    def completed_result(self, current_bytes, final_output, context):
        safe_context = {key: value for key, value in context.items()
                        if key != "rsa_private_key"}
        current_hex = current_bytes.hex()
        return {
            "ok": True,
            "status": "completed",
            "result": current_hex,
            "final_output": final_output,
            "final_output_hex": current_hex,
            "intermediate_results": self.steps,
            "steps": self.steps,
            "context": safe_context,
        }
