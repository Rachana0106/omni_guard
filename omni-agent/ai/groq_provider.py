import os
from typing import Optional
from groq import Groq

class GroqProvider:
    def __init__(self, api_key: Optional[str], model: str):
        self.key: Optional[str] = api_key if api_key else os.getenv("GROQ_API_KEY")
        self.model: str = model
        self.client: Optional[Groq] = Groq(api_key=self.key) if self.key else None

    def analyze(self, prompt: str, system_prompt: str) -> str:
        if not self.client:
            raise ValueError("No valid Groq API key available.")
        
        response = self.client.chat.completions.create(
            model=self.model,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": prompt}
            ],
            temperature=0.2,
            max_tokens=250
        )
        content = response.choices[0].message.content
        return content if content else "No response generated."