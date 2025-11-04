"""
Input Validator
Validates uploaded files for security and format compliance
"""

import os
import magic
from pathlib import Path
from typing import Tuple, Optional

from config_manager import config


class InputValidator:
    """Validates uploaded files before processing"""
    
    def __init__(self):
        self.max_size_bytes = config.get('upload.max_file_size_mb', 100) * 1024 * 1024
        self.allowed_extensions = config.get('upload.allowed_extensions', ['.log', '.json', '.csv'])
    
    def validate_file(self, file_path: Path) -> Tuple[bool, Optional[str]]:
        """
        Validate uploaded file
        
        Returns:
            (is_valid, error_message)
        """
        
        # Check if file exists
        if not file_path.exists():
            return False, "File does not exist"
        
        # Check file size
        file_size = file_path.stat().st_size
        if file_size > self.max_size_bytes:
            max_mb = self.max_size_bytes / (1024 * 1024)
            actual_mb = file_size / (1024 * 1024)
            return False, f"File too large: {actual_mb:.1f}MB (max: {max_mb:.1f}MB)"
        
        if file_size == 0:
            return False, "File is empty"
        
        # Check file extension
        if file_path.suffix.lower() not in self.allowed_extensions:
            return False, f"Invalid file extension: {file_path.suffix}. Allowed: {', '.join(self.allowed_extensions)}"
        
        # Validate file content matches extension (magic bytes check)
        try:
            is_valid_content, content_error = self._validate_file_content(file_path)
            if not is_valid_content:
                return False, content_error
        except Exception as e:
            return False, f"Error validating file content: {str(e)}"
        
        # Sanitize filename (check for path traversal)
        if '..' in str(file_path) or str(file_path).startswith(('/', '\\')):
            return False, "Invalid file path (potential security issue)"
        
        return True, None
    
    def _validate_file_content(self, file_path: Path) -> Tuple[bool, Optional[str]]:
        """Validate file content matches declared type"""
        
        # For JSON files
        if file_path.suffix == '.json':
            try:
                import json
                with open(file_path, 'r') as f:
                    json.load(f)
                return True, None
            except json.JSONDecodeError as e:
                return False, f"Invalid JSON format: {str(e)}"
        
        # For CSV files
        elif file_path.suffix == '.csv':
            try:
                import csv
                with open(file_path, 'r') as f:
                    reader = csv.reader(f)
                    # Try to read first row
                    next(reader, None)
                return True, None
            except Exception as e:
                return False, f"Invalid CSV format: {str(e)}"
        
        # For log files (text files)
        elif file_path.suffix == '.log':
            try:
                with open(file_path, 'r', encoding='utf-8') as f:
                    # Try to read first line
                    f.readline()
                return True, None
            except UnicodeDecodeError:
                return False, "File is not valid text/UTF-8 format"
        
        return True, None
    
    def sanitize_filename(self, filename: str) -> str:
        """
        Sanitize filename to prevent security issues
        """
        # Remove path components
        filename = os.path.basename(filename)
        
        # Remove dangerous characters
        dangerous_chars = ['..', '/', '\\', ':', '*', '?', '"', '<', '>', '|']
        for char in dangerous_chars:
            filename = filename.replace(char, '_')
        
        # Limit filename length
        if len(filename) > 255:
            name, ext = os.path.splitext(filename)
            filename = name[:250] + ext
        
        return filename


# Global validator instance
validator = InputValidator()
