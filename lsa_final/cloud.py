"""S3 integration, same bucket and raw-logs prefix as original dashboard."""
import os, time
from pathlib import Path

def client_bucket():
    import boto3
    from dotenv import load_dotenv
    load_dotenv(); bucket=os.getenv('S3_BUCKET')
    if not bucket: raise ValueError('Set S3_BUCKET in .env or environment')
    return boto3.client('s3',region_name=os.getenv('AWS_DEFAULT_REGION','us-east-2')),bucket

def upload(path,key):
    s3,bucket=client_bucket(); t=time.perf_counter();s3.upload_file(str(path),bucket,key);return time.perf_counter()-t

def roundtrip(path,key,dest):
    s3,bucket=client_bucket(); t=time.perf_counter(); s3.upload_file(str(path),bucket,key); s3.download_file(bucket,key,str(dest)); return time.perf_counter()-t
